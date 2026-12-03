package sandbox

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// These tests render deploy/helm/artex with `helm template` and check the security
// and wiring invariants the KubernetesBackend depends on. They skip when helm is not
// installed (and fail in CI). scripts/k3d-admission-check.sh checks the admission
// policies against a live API server.

const (
	chartDir = "../deploy/helm/artex"
	vapAPI   = "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy"
	testTag  = "0.8.0"
)

type k8sObj = map[string]any

// renderChart renders with images.tag set and the admission policy API available.
func renderChart(t *testing.T, set ...string) []k8sObj {
	t.Helper()
	out, err := helmTemplate(t, append([]string{"--api-versions", vapAPI}, setArgs(append([]string{"images.tag=" + testTag}, set...))...)...)
	if err != nil {
		t.Fatalf("helm template %v: %v\n%s", set, err, out)
	}
	var objs []k8sObj
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var o k8sObj
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode rendered chart: %v", err)
		}
		if o != nil {
			objs = append(objs, o)
		}
	}
	return objs
}

func setArgs(set []string) []string {
	var args []string
	for _, s := range set {
		args = append(args, "--set", s)
	}
	return args
}

// helmTemplate runs helm template; on error the output holds stderr.
func helmTemplate(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command(helmOrSkip(t), append([]string{"template", "rel", chartDir, "--namespace", "artex-ns"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return stderr.Bytes(), err
	}
	return out, nil
}

// helmOrSkip returns the helm binary. Locally a missing helm skips the chart tests;
// in CI it fails them, so they can never pass by not running.
func helmOrSkip(t *testing.T) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatal("helm not installed in CI: the chart tests would silently skip")
		}
		t.Skip("helm not installed")
	}
	return helm
}

func findObj(objs []k8sObj, kind, name string) k8sObj {
	for _, o := range objs {
		if o["kind"] == kind && dig(o, "metadata", "name") == name {
			return o
		}
	}
	return nil
}

func objsOfKind(objs []k8sObj, kind string) []k8sObj {
	var out []k8sObj
	for _, o := range objs {
		if o["kind"] == kind {
			out = append(out, o)
		}
	}
	return out
}

// podSpecOf returns the pod spec of a workload or a bare Pod.
func podSpecOf(o k8sObj) any {
	if o["kind"] == "Pod" {
		return o["spec"]
	}
	return dig(o, "spec", "template", "spec")
}

func containerEnv(c any) (plain map[string]string, refs map[string]any) {
	plain, refs = map[string]string{}, map[string]any{}
	env, _ := dig(c, "env").([]any)
	for _, e := range env {
		name := dig(e, "name").(string)
		if v, ok := dig(e, "value").(string); ok {
			plain[name] = v
		} else {
			refs[name] = dig(e, "valueFrom")
		}
	}
	return plain, refs
}

func runnerEnv(t *testing.T, objs []k8sObj) (map[string]string, map[string]any) {
	t.Helper()
	r := findObj(objs, "Deployment", "rel-artex-runner")
	if r == nil {
		t.Fatal("runner not rendered")
	}
	return containerEnv(dig(podSpecOf(r), "containers", 0))
}

func strList(v any) []string {
	var out []string
	s, _ := v.([]any)
	for _, x := range s {
		out = append(out, x.(string))
	}
	return out
}

// mounts maps mount paths of a container to "<volume>:<subPath>".
func mounts(c any) map[string]string {
	out := map[string]string{}
	for _, m := range dig(c, "volumeMounts").([]any) {
		sub, _ := dig(m, "subPath").(string)
		out[dig(m, "mountPath").(string)] = dig(m, "name").(string) + ":" + sub
	}
	return out
}

func TestHelmChartPodSecurityBaseline(t *testing.T) {
	objs := renderChart(t)
	workloads := append(append(objsOfKind(objs, "Deployment"), objsOfKind(objs, "StatefulSet")...), objsOfKind(objs, "Pod")...)
	if len(workloads) < 3 { // panel, runner, postgres (+ helm test pod)
		t.Fatalf("workloads = %d", len(workloads))
	}
	for _, w := range workloads {
		name := dig(w, "metadata", "name").(string)
		spec := podSpecOf(w)
		if dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
			t.Errorf("%s: pod seccompProfile = %v", name, dig(spec, "securityContext", "seccompProfile"))
		}
		for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
			if dig(spec, k) == true {
				t.Errorf("%s: %s=true", name, k)
			}
		}
		for _, v := range func() []any { v, _ := dig(spec, "volumes").([]any); return v }() {
			if dig(v, "hostPath") != nil {
				t.Errorf("%s: hostPath volume %v", name, v)
			}
		}
		if isRunner := strings.HasSuffix(name, "-runner"); dig(spec, "automountServiceAccountToken") != false && !isRunner {
			t.Errorf("%s: service account token mounted", name)
		}
		all := dig(spec, "containers").([]any)
		if ics, ok := dig(spec, "initContainers").([]any); ok {
			all = append(all, ics...)
		}
		for _, c := range all {
			sc := dig(c, "securityContext")
			if dig(sc, "allowPrivilegeEscalation") != false || dig(sc, "privileged") == true || dig(sc, "readOnlyRootFilesystem") != true {
				t.Errorf("%s/%s: security context %v", name, dig(c, "name"), sc)
			}
			if d := strList(dig(sc, "capabilities", "drop")); !slices.Equal(d, []string{"ALL"}) {
				t.Errorf("%s: capabilities.drop = %v", name, d)
			}
			if dig(c, "resources") == nil {
				t.Errorf("%s/%s: no resources", name, dig(c, "name"))
			}
		}
	}
	panel := podSpecOf(findObj(objs, "Deployment", "rel-artex-panel"))
	if got := strList(dig(panel, "containers", 0, "securityContext", "capabilities", "add")); !slices.Equal(got, []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}) {
		t.Errorf("panel capabilities = %v", got)
	}
	runner := podSpecOf(findObj(objs, "Deployment", "rel-artex-runner"))
	for _, c := range []any{dig(panel, "initContainers", 0), dig(runner, "initContainers", 0), dig(runner, "containers", 0)} {
		if got := strList(dig(c, "securityContext", "capabilities", "add")); !slices.Equal(got, []string{"CHOWN"}) {
			t.Errorf("%v capabilities = %v", dig(c, "name"), got)
		}
	}
	// The runner token never appears in a probe's argv: the shell pipes it to curl.
	probe := strings.Join(strList(dig(runner, "containers", 0, "readinessProbe", "exec", "command")), " ")
	if !strings.Contains(probe, "| curl -fsS -H @-") || strings.Contains(probe, "curl -fsS -H \"Authorization") {
		t.Errorf("runner readiness probe passes the token in argv: %s", probe)
	}
}

// Task pods reach only the sandbox claim, which holds tasks/ and egress-audit/
// and nothing of the panel's: a sub path resolving anywhere on it stays there.
func TestHelmChartSandboxVolumeHoldsOnlyTaskData(t *testing.T) {
	objs := renderChart(t)
	panel := podSpecOf(findObj(objs, "Deployment", "rel-artex-panel"))
	runner := podSpecOf(findObj(objs, "Deployment", "rel-artex-runner"))
	claims := map[string]string{}
	for _, spec := range []any{panel, runner} {
		for _, v := range dig(spec, "volumes").([]any) {
			if c, ok := dig(v, "persistentVolumeClaim", "claimName").(string); ok {
				claims[dig(v, "name").(string)] = c
			}
		}
	}
	if claims["data"] != "rel-artex-data" || claims["sandbox"] != "rel-artex-sandbox" || claims["keys"] != "rel-artex-keys" {
		t.Fatalf("claims %v", claims)
	}
	want := map[string]string{"/app/data": "data:", "/app/keys": "keys:", "/tmp": "tmp:",
		"/app/data/tasks": "sandbox:tasks", "/app/data/egress-audit": "sandbox:egress-audit"}
	if got := mounts(dig(panel, "containers", 0)); !maps.Equal(got, want) {
		t.Errorf("panel mounts %v", got)
	}
	if got := mounts(dig(runner, "containers", 0)); !maps.Equal(got, map[string]string{"/app/data/tasks": "sandbox:tasks", "/app/data/egress-audit": "sandbox:egress-audit"}) {
		t.Errorf("runner mounts %v", got)
	}
	plain, _ := runnerEnv(t, objs)
	if plain["ARTEX_KUBE_DATA_CLAIM"] != "rel-artex-sandbox" {
		t.Errorf("task pods mount %q", plain["ARTEX_KUBE_DATA_CLAIM"])
	}
	// The runner's init container refuses symlinked tasks/ or egress-audit/.
	script := strings.Join(strList(dig(runner, "initContainers", 0, "command")), " ")
	for _, want := range []string{`[ -L "/sandbox/$d" ]`, `chown 0:0 "/sandbox/$d"`, `chmod 0755 "/sandbox/$d"`} {
		if !strings.Contains(script, want) {
			t.Errorf("runner init lacks %q: %s", want, script)
		}
	}
}

func TestHelmChartRunnerRBACIsMinimal(t *testing.T) {
	objs := renderChart(t)
	if len(objsOfKind(objs, "ClusterRole"))+len(objsOfKind(objs, "ClusterRoleBinding")) != 0 {
		t.Fatal("chart grants cluster-wide RBAC")
	}
	roles := objsOfKind(objs, "Role")
	if len(roles) != 1 {
		t.Fatalf("roles %v", roles)
	}
	want := map[string][]string{
		"/pods":                             {"get", "list", "create", "delete"},
		"/pods/exec":                        {"get", "create"},
		"/services":                         {"get", "list", "create", "delete"},
		"networking.k8s.io/networkpolicies": {"get", "list", "create", "update", "delete"},
	}
	got := map[string][]string{}
	for _, r := range roles[0]["rules"].([]any) {
		for _, g := range strList(dig(r, "apiGroups")) {
			for _, rs := range strList(dig(r, "resources")) {
				got[g+"/"+rs] = strList(dig(r, "verbs"))
			}
		}
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Errorf("rule %s = %v, want %v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("extra rules: %v", got)
	}
	rb := findObj(objs, "RoleBinding", "rel-artex-runner")
	if dig(rb, "subjects", 0, "name") != "rel-artex-runner" || dig(rb, "subjects", 0, "namespace") != "artex-ns" {
		t.Errorf("binding %v", rb)
	}
}

// policyExprs returns a policy's validation expressions and its variables.
func policyExprs(t *testing.T, objs []k8sObj, name string) (string, map[string]string) {
	t.Helper()
	vap := findObj(objs, "ValidatingAdmissionPolicy", "artex-ns-rel-artex-"+name)
	if vap == nil || findObj(objs, "ValidatingAdmissionPolicyBinding", "artex-ns-rel-artex-"+name) == nil {
		t.Fatalf("policy or binding %s missing", name)
	}
	if got := dig(vap, "spec", "matchConditions", 0, "expression"); got != "request.userInfo.username == 'system:serviceaccount:artex-ns:rel-artex-runner'" || dig(vap, "spec", "failurePolicy") != "Fail" {
		t.Errorf("%s scoped to %v", name, got)
	}
	var exprs []string
	for _, v := range dig(vap, "spec", "validations").([]any) {
		exprs = append(exprs, dig(v, "expression").(string))
	}
	vars := map[string]string{}
	if vs, ok := dig(vap, "spec", "variables").([]any); ok {
		for _, v := range vs {
			vars[dig(v, "name").(string)] = dig(v, "expression").(string)
		}
	}
	return strings.Join(exprs, "\n"), vars
}

// emptyDirName lists the worker emptyDirs the policy admits (pycache-*: #777).
var emptyDirName = regexp.MustCompile(`^(tmp|home|pycache-(workspace|tmp|home))$`)

// podNameRE is the backend's pod name pattern without its capture groups.
var podNameRE = strings.NewReplacer("(", "", ")", "").Replace(kubePodNameRE.String())

// The admission policies must admit the pods the backend really builds and hold
// the clauses a mutation would drop (scripts/k3d-admission-check.sh tests them live).
func TestHelmChartAdmissionPolicyMatchesBackend(t *testing.T) {
	objs := renderChart(t)
	pods, vars := policyExprs(t, objs, "task-pods")
	plain, _ := runnerEnv(t, objs)
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.WorkerImage, c.ProxyImage = plain[EnvWorkerImage], plain[EnvProxyImage]
		c.DataClaim, c.ServiceAccount = plain["ARTEX_KUBE_DATA_CLAIM"], plain["ARTEX_KUBE_SERVICE_ACCOUNT"]
	})
	kt := &kubeTask{taskID: "task-1.a_b", hash: kubeTaskHash("task-1.a_b"), proxyIP: "10.43.0.10"}
	for _, pod := range []map[string]any{b.workerPodObj(kubePodName("artex-w-", kt.hash, ""), kt), b.proxyPodObj(kubePodName("artex-p-", kt.hash, ""), kt, nil, nil)} {
		meta, spec := pod["metadata"].(map[string]any), pod["spec"].(map[string]any)
		if !kubePodNameRE.MatchString(meta["name"].(string)) || !strings.Contains(pods, "matches('"+podNameRE+"')") {
			t.Errorf("pod name %v vs policy", meta["name"])
		}
		c := spec["containers"].([]any)[0].(map[string]any)
		comp := map[string]string{kubeWorkerName: ComponentWorker, kubeProxyName: ComponentProxy}[c["name"].(string)]
		if l := meta["labels"].(map[string]string); len(l) != 3 || l[LabelManagedBy] != ManagedByRunner || l[LabelTaskHash] != kt.hash || l[LabelComponent] != comp ||
			!strings.Contains(vars["labels"], "'"+comp+"'") {
			t.Errorf("labels %v not exactly what the policy expects", l)
		}
		if !strings.Contains(pods, "'"+spec["serviceAccountName"].(string)+"'") || !strings.Contains(pods, "'"+c["image"].(string)+"'") {
			t.Errorf("policy does not admit %v / %v", spec["serviceAccountName"], c["image"])
		}
		for _, v := range spec["volumes"].([]any) {
			v := v.(map[string]any)
			if pvc, ok := v["persistentVolumeClaim"].(map[string]any); ok {
				if v["name"] != "data" || !strings.Contains(pods, "claimName == '"+pvc["claimName"].(string)+"'") {
					t.Errorf("policy does not admit claim %v", v)
				}
			} else if ed, _ := v["emptyDir"].(map[string]any); ed == nil || ed["medium"] != "Memory" || !emptyDirName.MatchString(v["name"].(string)) {
				t.Errorf("volume %v outside the policy", v)
			}
		}
		// No probe or hook names a host; the only probe is the proxy's tcpSocket.
		if _, ok := c["livenessProbe"]; ok || c["lifecycle"] != nil || c["startupProbe"] != nil ||
			(c["readinessProbe"] != nil && (comp != ComponentProxy || dig(c, "readinessProbe", "tcpSocket", "host") != nil)) {
			t.Errorf("%s probes or hooks outside the policy", comp)
		}
		if dns, _ := spec["dnsPolicy"].(string); (comp == ComponentWorker) != (dns == "None") || (dns != "" && dns != "None") {
			t.Errorf("%s dnsPolicy %q", comp, dns)
		}
		if lim := dig(c, "resources", "limits").(map[string]string); lim["cpu"] == "" || lim["memory"] == "" || comp == ComponentWorker && lim["ephemeral-storage"] != "1Gi" ||
			comp == ComponentProxy && (lim["cpu"] != "500m" || lim["memory"] != "256Mi") ||
			comp == ComponentWorker && (lim["cpu"] != b.cfg.WorkerCPULimit || lim["memory"] != b.cfg.WorkerMemoryLimit) {
			t.Errorf("%s limits %v outside the policy caps", comp, lim)
		}
		for _, k := range []string{"hostUsers", "imagePullSecrets", "hostname", "subdomain"} {
			if spec[k] != nil {
				t.Errorf("%s sets %s", comp, k)
			}
		}
		for _, m := range c["volumeMounts"].([]any) {
			m := m.(map[string]any)
			name, mp := m["name"].(string), m["mountPath"].(string)
			if want := map[string]string{"data": map[string]string{ComponentWorker: "/workspace", ComponentProxy: "/audit"}[comp], "tmp": "/tmp", "home": "/home/exec"}[name]; mp != want &&
				!(strings.HasPrefix(name, "pycache-") && strings.HasPrefix(mp, "/usr/local/lib/artex-pycache/")) {
				t.Errorf("%s mount %s at %s outside the policy", comp, name, mp)
			}
		}
		for _, m := range c["volumeMounts"].([]any) {
			m := m.(map[string]any)
			re := map[string]string{ComponentWorker: `^tasks/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`, ComponentProxy: `^egress-audit/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`}[comp]
			if sub, _ := m["subPath"].(string); m["name"] == "data" && (!strings.Contains(pods, "'"+re+"'") || !regexp.MustCompile(re).MatchString(sub)) {
				t.Errorf("mount %v not admitted by %s", m, re)
			}
		}
	}
	// Clauses a weakened policy would lose.
	for _, want := range []string{"variables.c.securityContext.privileged", "!variables.c.securityContext.allowPrivilegeEscalation",
		"variables.c.securityContext.capabilities.drop == ['ALL']", "object.spec.securityContext.runAsUser == 10001",
		"variables.c.securityContext.readOnlyRootFilesystem", "!has(object.spec.securityContext.fsGroup)", "object.spec.nodeName == ''",
		"object.metadata.labels == variables.labels", "size(object.spec.containers) == 1", "!has(variables.c.livenessProbe)",
		"!has(variables.c.lifecycle)", "!has(variables.c.readinessProbe.tcpSocket.host)", "!has(m.mountPropagation) || m.mountPropagation == 'None'",
		"!object.spec.hostUsers", "'ephemeral-storage' in dyn(variables.c.resources).limits", "quantity(dyn(v.emptyDir).sizeLimit).compareTo(quantity('512Mi')) <= 0",
		"v.emptyDir.medium == 'Memory'", "m.mountPath.startsWith('/usr/local/lib/artex-pycache/')", "m.mountPath == '/audit'"} {
		if !strings.Contains(pods, want) || strings.Contains(pods, "true ||") {
			t.Errorf("task-pods policy lacks %q", want)
		}
	}
	vap := findObj(objs, "ValidatingAdmissionPolicy", "artex-ns-rel-artex-task-objects")
	if ops := strList(dig(vap, "spec", "matchConstraints", "resourceRules", 0, "operations")); !slices.Equal(ops, []string{"CREATE", "UPDATE", "DELETE", "CONNECT"}) {
		t.Errorf("task-objects operations %v", ops)
	}
	objects, _ := policyExprs(t, objs, "task-objects")
	for _, want := range []string{"request.name.matches('" + podNameRE + "')", "request.name.matches('^artex-p-[0-9a-f]{32}$')", "request.name.matches('^artex-[wp]-[0-9a-f]{32}$')"} {
		if !strings.Contains(objects, want) {
			t.Errorf("task-objects lacks %q", want)
		}
	}
}

// Without the admission API the chart refuses to render, unless told to.
func TestHelmChartAdmissionPolicyRequired(t *testing.T) {
	out, err := helmTemplate(t, "--set", "images.tag="+testTag)
	if err == nil || !strings.Contains(string(out), "unsafeDisable") {
		t.Fatalf("rendered without the admission API: %v %s", err, out)
	}
	out, err = helmTemplate(t, "--set", "images.tag="+testTag, "--set", "sandbox.admissionPolicy.unsafeDisable=true")
	if err != nil || bytes.Contains(out, []byte("kind: ValidatingAdmissionPolicy")) || !bytes.Contains(out, []byte("kind: Role")) {
		t.Errorf("unsafeDisable: %v", err)
	}
	if out, err := helmTemplate(t, "--set", "sandbox.mode=off"); err != nil {
		t.Errorf("sandbox off needs no admission API: %s", out)
	}
}

func TestHelmChartSchemaRejectsUnsafeValues(t *testing.T) {
	for _, set := range []string{
		"sandbox.mode=permissive",
		"sandbox.unknown=1",
		"sandbox.admissionPolicy.enabled=false",
		"panel.env.MY_API_KEY=x",
		"panel.env.ARTEX_ALLOW_UNISOLATED=1",
		"panel.env.ARTEX_PG_DSN=postgres://x",
		"panel.env.ARTEX_SANDBOX=off",
		"panel.env.ARTEX_RUNNER_URL=http://evil",
		"panel.replicas=2",
		"persistence.sandbox.accessMode=ReadWriteOncePod",
		"persistence.data.accessMode=ReadWriteMany",
		"sandbox.proxyDeniedCIDRs={fc00::/7}",
		"sandbox.proxyDeniedCIDRs={0.0.0.0/0}",
		"sandbox.clusterCIDRs={0.0.0.0/0}",
		"sandbox.clusterCIDRs={::/0}",
		"sandbox.clusterCIDRs={::ffff:10.0.0.0/104}",
		"sandbox.clusterCIDRs={10.0.0.300/8}",
		"sandbox.podReadyTimeout=0s",
		"sandbox.dns.podLabels=null",
		"images.worker.digest=sha256:short",
		"images.pullPolicy=Sometimes",
		"postgres.enabled=false",
	} {
		out, err := helmTemplate(t, "--api-versions", vapAPI, "--set", "images.tag="+testTag, "--set", set)
		if err == nil {
			t.Errorf("--set %s accepted", set)
		} else if !regexp.MustCompile(`schema|required`).Match(out) {
			t.Errorf("--set %s failed for an unexpected reason: %s", set, out)
		}
	}
}

const taskNSName = "artex-tasks"

// taskNSValues switch the chart to a dedicated task namespace.
var taskNSValues = []string{"sandbox.taskNamespace.name=" + taskNSName, "persistence.sandbox.accessMode=ReadWriteMany",
	"sandbox.taskNamespace.data.volumeName=artex-task-pv"}

func TestHelmChartTaskNamespace(t *testing.T) {
	objs := renderChart(t, append(taskNSValues, "sandbox.maxTasks=5")...)
	ns := findObj(objs, "Namespace", taskNSName)
	if dig(ns, "metadata", "labels", "pod-security.kubernetes.io/enforce") != "restricted" || dig(ns, "metadata", "annotations", "helm.sh/resource-policy") != "keep" {
		t.Errorf("task namespace %v", dig(ns, "metadata"))
	}
	deny := findObj(objs, "NetworkPolicy", "rel-artex-default-deny")
	if dig(deny, "metadata", "namespace") != taskNSName || len(dig(deny, "spec", "podSelector").(map[string]any)) != 0 ||
		!slices.Equal(strList(dig(deny, "spec", "policyTypes")), []string{"Ingress", "Egress"}) {
		t.Errorf("task namespace default-deny %v", deny)
	}
	if q := findObj(objs, "ResourceQuota", "rel-artex-tasks"); dig(q, "spec", "hard", "pods") != "10" || dig(q, "metadata", "namespace") != taskNSName {
		t.Errorf("quota %v", q)
	}
	if findObj(objs, "LimitRange", "rel-artex-tasks") == nil {
		t.Error("no LimitRange")
	}
	pvc := findObj(objs, "PersistentVolumeClaim", "rel-artex-task-data")
	if dig(pvc, "metadata", "namespace") != taskNSName || dig(pvc, "spec", "volumeName") != "artex-task-pv" ||
		!slices.Equal(strList(dig(pvc, "spec", "accessModes")), []string{"ReadWriteMany"}) {
		t.Errorf("task data claim %v", pvc)
	}
	// The runner's Role, binding and the task service account live in the task
	// namespace only; the policies bind to it.
	if len(objsOfKind(objs, "Role")) != 1 || dig(findObj(objs, "Role", "rel-artex-runner"), "metadata", "namespace") != taskNSName ||
		dig(findObj(objs, "RoleBinding", "rel-artex-runner"), "metadata", "namespace") != taskNSName ||
		dig(findObj(objs, "ServiceAccount", "rel-artex-task"), "metadata", "namespace") != taskNSName {
		t.Error("runner Role, binding or task service account outside the task namespace")
	}
	if dig(findObj(objs, "RoleBinding", "rel-artex-runner"), "subjects", 0, "namespace") != "artex-ns" {
		t.Error("binding subject not the runner in the release namespace")
	}
	for _, b := range objsOfKind(objs, "ValidatingAdmissionPolicyBinding") {
		if dig(b, "spec", "matchResources", "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != taskNSName {
			t.Errorf("policy binding %v", dig(b, "metadata", "name"))
		}
	}
	plain, refs := runnerEnv(t, objs)
	if plain["ARTEX_KUBE_NAMESPACE"] != taskNSName || refs["ARTEX_KUBE_NAMESPACE"] != nil || plain["ARTEX_KUBE_DATA_CLAIM"] != "rel-artex-task-data" || refs["ARTEX_KUBE_PIN_NODE"] != nil {
		t.Errorf("runner env %v %v", plain, refs)
	}
	pods, _ := policyExprs(t, objs, "task-pods")
	if !strings.Contains(pods, "claimName == 'rel-artex-task-data'") || !strings.Contains(pods, "!has(object.spec.affinity)") {
		t.Error("task-pods policy does not follow the task namespace claim and RWX")
	}
	// The runner itself still mounts the release namespace's sandbox claim.
	if c := dig(podSpecOf(findObj(objs, "Deployment", "rel-artex-runner")), "volumes", 0, "persistentVolumeClaim", "claimName"); c != "rel-artex-sandbox" {
		t.Errorf("runner claim %v", c)
	}
}

// A task namespace needs ReadWriteMany storage it can share, and a name of its own.
func TestHelmChartTaskNamespaceRequirements(t *testing.T) {
	for _, set := range [][]string{
		{"sandbox.taskNamespace.name=" + taskNSName},
		{"sandbox.taskNamespace.name=artex-ns", "persistence.sandbox.accessMode=ReadWriteMany", "sandbox.taskNamespace.data.volumeName=pv"},
		{"sandbox.taskNamespace.name=" + taskNSName, "persistence.sandbox.accessMode=ReadWriteMany"},
	} {
		if out, err := helmTemplate(t, append([]string{"--api-versions", vapAPI}, setArgs(append([]string{"images.tag=" + testTag}, set...))...)...); err == nil {
			t.Errorf("%v accepted", set)
		} else if !regexp.MustCompile(`ReadWriteMany|must differ|volumeName`).Match(out) {
			t.Errorf("%v failed for an unexpected reason: %s", set, out)
		}
	}
}

func TestHelmChartRunnerEnvMatchesBackend(t *testing.T) {
	objs := renderChart(t, "sandbox.clusterCIDRs={10.42.0.0/16,10.43.0.0/16,fd00:42::/56,172.18.0.0/16}")
	plain, refs := runnerEnv(t, objs)
	if plain[EnvRunnerBackend] != BackendKubernetes {
		t.Fatalf("runner backend env = %q", plain[EnvRunnerBackend])
	}
	// Every ARTEX_KUBE_* name the chart sets must be one the backend reads.
	src, err := os.ReadFile("kube.go")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for k := range plain {
		names = append(names, k)
	}
	for k := range refs {
		names = append(names, k)
	}
	for _, name := range names {
		if strings.HasPrefix(name, "ARTEX_KUBE_") && !bytes.Contains(src, []byte(`"`+name+`"`)) {
			t.Errorf("chart sets %s but kube.go never reads it", name)
		}
	}
	// The rendered plain values parse with the backend's own config reader.
	for k, v := range plain {
		t.Setenv(k, v)
	}
	t.Setenv("ARTEX_KUBE_NAMESPACE", "artex-ns")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatalf("KubeConfigFromEnv on rendered env: %v", err)
	}
	if !slices.Equal(cfg.ClusterCIDRs, []string{"10.42.0.0/16", "10.43.0.0/16", "fd00:42::/56", "172.18.0.0/16"}) {
		t.Errorf("cluster CIDRs = %v", cfg.ClusterCIDRs)
	}
	if cfg.TasksSubPath != "tasks" || cfg.AuditSubPath != "egress-audit" || cfg.ServiceAccount != "rel-artex-task" {
		t.Errorf("sub paths %q %q, service account %q", cfg.TasksSubPath, cfg.AuditSubPath, cfg.ServiceAccount)
	}
	if findObj(objs, "ServiceAccount", cfg.ServiceAccount)["automountServiceAccountToken"] != false {
		t.Error("task service account mounts its token")
	}
	if plain[EnvWorkerImage] != "ghcr.io/baarai/artex-worker:"+testTag || plain[EnvProxyImage] != "ghcr.io/baarai/artex-egress-proxy:"+testTag {
		t.Errorf("images = %s %s", plain[EnvWorkerImage], plain[EnvProxyImage])
	}
	if m := mounts(dig(podSpecOf(findObj(objs, "Deployment", "rel-artex-runner")), "containers", 0)); m[plain[EnvWorkspaceRoot]] != "sandbox:"+cfg.TasksSubPath || m[plain[EnvAuditRoot]] != "sandbox:"+cfg.AuditSubPath {
		t.Errorf("runner mounts %v vs roots %s %s", m, plain[EnvWorkspaceRoot], plain[EnvAuditRoot])
	}
	pplain, _ := containerEnv(dig(podSpecOf(findObj(objs, "Deployment", "rel-artex-panel")), "containers", 0))
	for k := range pplain {
		if strings.HasPrefix(k, "ARTEX_KUBE_") {
			t.Errorf("panel env has %s", k)
		}
	}
}
