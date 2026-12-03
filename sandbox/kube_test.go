package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestKubeBackend(t *testing.T, f *fakeKubeAPI, srv *httptest.Server, mods ...func(*KubeConfig)) *KubernetesBackend {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := KubeConfig{
		APIServer:       srv.URL,
		TokenPath:       tok,
		Namespace:       f.ns,
		DataClaim:       "artex-data",
		WorkerImage:     "artex-worker:test",
		ProxyImage:      "artex-egress-proxy:test",
		WorkspaceRoot:   filepath.Join(dir, "tasks"),
		AuditRoot:       filepath.Join(dir, "audit"),
		PodReadyTimeout: 3 * time.Second,
		allowPlainHTTP:  true,
	}
	for _, m := range mods {
		m(&cfg)
	}
	b, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatalf("NewKubernetesBackend: %v", err)
	}
	return b
}

func execReq(argv ...string) ExecRequest {
	req := ExecRequest{Argv: argv}
	if err := ValidateExecRequest(&req); err != nil {
		panic(err)
	}
	return req
}

func TestNewKubernetesBackendValidation(t *testing.T) {
	base := KubeConfig{APIServer: "http://127.0.0.1:1", Namespace: "ns", DataClaim: "c", allowPlainHTTP: true}
	if _, err := NewKubernetesBackend(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	plain := base
	plain.allowPlainHTTP = false
	if _, err := NewKubernetesBackend(plain); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("http:// API server accepted outside tests: %v", err)
	}
	for _, sp := range [][2]string{{".", "audit"}, {"x", "x"}, {"data", "data/audit"}, {"a/b/../t", "a/t/x"}, {"tasks", "./"}} {
		c := base
		c.TasksSubPath, c.AuditSubPath = sp[0], sp[1]
		if _, err := NewKubernetesBackend(c); err == nil {
			t.Errorf("sub paths %q accepted", sp)
		}
	}
	noClaim := base
	noClaim.DataClaim = ""
	if _, err := NewKubernetesBackend(noClaim); err == nil {
		t.Fatal("missing data claim accepted")
	}
	for _, sp := range []string{"/abs", "../up", "a/../../b"} {
		c := base
		c.TasksSubPath = sp
		if _, err := NewKubernetesBackend(c); err == nil {
			t.Fatalf("sub path %q accepted", sp)
		}
	}
	noAPI := base
	noAPI.APIServer = ""
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := NewKubernetesBackend(noAPI); err == nil {
		t.Fatal("no API server and no in-cluster env accepted")
	}
	httpsNoCA := base
	httpsNoCA.APIServer = "https://127.0.0.1:6443"
	httpsNoCA.CAPath = filepath.Join(t.TempDir(), "missing.crt")
	if _, err := NewKubernetesBackend(httpsNoCA); err == nil {
		t.Fatal("https API server without a readable CA accepted")
	}
}

func TestKubeExecCreatesIsolatedTaskAndRunsCommand(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.ClusterCIDRs = []string{"10.42.0.0/16", "10.43.0.0/16"} })
	ctx := context.Background()
	taskID := "Task_1"
	h := kubeTaskHash(taskID)

	req := execReq("sh", "-c", "echo hi; echo err >&2")
	req.Env = map[string]string{"FOO": "a b; $(rm -rf /)", "BAR": "x=y"}
	req.Workdir = "/workspace/sub"
	req.ScopeDomains = []string{"example.com"}
	req.ScopeCIDRs = []string{"203.0.113.0/24", "10.1.2.3"}
	f.execFn = func(_ string, argv []string) (string, string, int) { return "hi\n", "err\n", 0 }

	res, err := b.Exec(ctx, taskID, req)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "hi\n" || res.Stderr != "err\n" || res.TimedOut || res.Truncated {
		t.Fatalf("result = %+v", res)
	}

	// Ordering: both NetworkPolicies exist before any pod is created.
	ops := f.opsSnapshot()
	firstPod := -1
	policies := 0
	for i, op := range ops {
		if strings.HasPrefix(op, "create pods/") && firstPod < 0 {
			firstPod = i
		}
		if strings.HasPrefix(op, "create networkpolicies/") {
			if firstPod >= 0 {
				t.Fatalf("network policy created after a pod: %v", ops)
			}
			policies++
		}
	}
	if policies != 2 || firstPod < 0 {
		t.Fatalf("ops = %v", ops)
	}

	svc := f.obj("services", "artex-p-"+h)
	clusterIP := dig(svc, "spec", "clusterIP").(string)

	// Exec argv: env(1) clears the environment, sets workdir, the worker base env and
	// the request env, then artex-exec-wrap; every value is one argv element.
	// The base env comes last so it wins over anything in the request.
	wantArgv := []string{"/usr/bin/env", "-i", "-C", "/workspace/sub", "BAR=x=y", "FOO=a b; $(rm -rf /)"}
	for _, kv := range workerBaseEnv(clusterIP) {
		wantArgv = append(wantArgv, kv[0]+"="+kv[1])
	}
	wantArgv = append(wantArgv, "/usr/local/bin/artex-exec-wrap", strconv.Itoa(DefaultTimeoutMS), "--", "sh", "-c", "echo hi; echo err >&2")
	if got := f.lastExec(); strings.Join(got, "\x00") != strings.Join(wantArgv, "\x00") {
		t.Fatalf("exec argv\n got %q\nwant %q", got, wantArgv)
	}
	// Before the first command, the network paths were probed in both pods.
	f.mu.Lock()
	probes := strings.Join(f.execContainers, ",")
	firstProbe := strings.Join(f.execs[0], " ")
	f.mu.Unlock()
	if probes != "worker,egress-proxy,worker,egress-proxy,worker" || !strings.Contains(firstProbe, "/dev/tcp/"+clusterIP+"/3128") {
		t.Fatalf("network probes = %s (%s)", probes, firstProbe)
	}
	if sel := dig(svc, "spec", "selector").(map[string]any); sel[LabelComponent] != ComponentProxy || sel[LabelTaskHash] != h {
		t.Fatalf("service selector = %v", sel)
	}

	// Worker pod hardening.
	w := f.obj("pods", "artex-w-"+h)
	if w == nil {
		t.Fatal("worker pod missing")
	}
	spec := dig(w, "spec")
	for k, want := range map[string]any{
		"automountServiceAccountToken": false, "enableServiceLinks": false, "hostNetwork": false,
		"hostPID": false, "hostIPC": false, "dnsPolicy": "None",
	} {
		if got := dig(spec, k); got != want {
			t.Errorf("worker spec.%s = %v, want %v", k, got, want)
		}
	}
	if dig(spec, "securityContext", "runAsNonRoot") != true || dig(spec, "securityContext", "runAsUser") != float64(WorkerUID) ||
		dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
		t.Errorf("worker pod securityContext = %v", dig(spec, "securityContext"))
	}
	c := dig(spec, "containers", 0)
	if dig(c, "securityContext", "readOnlyRootFilesystem") != true || dig(c, "securityContext", "allowPrivilegeEscalation") != false ||
		dig(c, "securityContext", "privileged") != false || dig(c, "securityContext", "capabilities", "drop", 0) != "ALL" {
		t.Errorf("worker container securityContext = %v", dig(c, "securityContext"))
	}
	if dig(c, "image") != "artex-worker:test" || dig(c, "command", 0) != "/usr/local/bin/artex-exec-wrap" {
		t.Errorf("worker image/command = %v %v", dig(c, "image"), dig(c, "command"))
	}
	if dig(c, "volumeMounts", 0, "subPath") != "tasks/"+taskID || dig(c, "volumeMounts", 0, "mountPath") != "/workspace" {
		t.Errorf("worker workspace mount = %v", dig(c, "volumeMounts", 0))
	}
	if dig(spec, "volumes", 0, "persistentVolumeClaim", "claimName") != "artex-data" {
		t.Errorf("worker data volume = %v", dig(spec, "volumes", 0))
	}
	if len(dig(c, "volumeMounts").([]any)) != 3 {
		t.Errorf("worker has unexpected mounts: %v", dig(c, "volumeMounts"))
	}
	env := envOf(c)
	if env["HTTP_PROXY"] != "http://"+clusterIP+":3128" || env["ALL_PROXY"] != "socks5h://"+clusterIP+":1080" {
		t.Errorf("worker proxy env = %v (clusterIP %s)", env, clusterIP)
	}
	for k := range env {
		if IsForbiddenEnvName(k) {
			t.Errorf("worker env carries forbidden %s", k)
		}
	}
	if dig(w, "metadata", "annotations", AnnotationTaskID) != taskID {
		t.Errorf("worker annotations = %v", dig(w, "metadata", "annotations"))
	}

	// Proxy pod: scope in env, audit sub path, same hardening.
	p := f.obj("pods", "artex-p-"+h)
	pc := dig(p, "spec", "containers", 0)
	penv := envOf(pc)
	if penv["ARTEX_SCOPE_DOMAINS"] != "example.com" || penv["ARTEX_SCOPE_CIDRS"] != "203.0.113.0/24,10.1.2.3" || penv["ARTEX_TASK_ID"] != taskID {
		t.Errorf("proxy env = %v", penv)
	}
	if dig(pc, "volumeMounts", 0, "subPath") != "egress-audit/"+taskID || dig(pc, "volumeMounts", 0, "mountPath") != "/audit" {
		t.Errorf("proxy audit mount = %v", dig(pc, "volumeMounts", 0))
	}
	if dig(p, "spec", "automountServiceAccountToken") != false || dig(pc, "securityContext", "readOnlyRootFilesystem") != true {
		t.Errorf("proxy pod not hardened")
	}
	if dig(p, "spec", "dnsConfig", "options", 0, "name") != "ndots" || dig(p, "spec", "dnsConfig", "options", 0, "value") != "1" {
		t.Errorf("proxy dnsConfig = %v", dig(p, "spec", "dnsConfig"))
	}

	// Worker policy: egress only to own proxy on proxy ports, no ingress.
	wp := f.obj("networkpolicies", "artex-w-"+h)
	if dig(wp, "spec", "podSelector", "matchLabels", LabelComponent) != ComponentWorker ||
		dig(wp, "spec", "podSelector", "matchLabels", LabelTaskHash) != h {
		t.Errorf("worker policy selector = %v", dig(wp, "spec", "podSelector"))
	}
	if n := len(dig(wp, "spec", "ingress").([]any)); n != 0 {
		t.Errorf("worker policy allows ingress: %v", dig(wp, "spec", "ingress"))
	}
	eg := dig(wp, "spec", "egress").([]any)
	if len(eg) != 1 || dig(eg[0], "to", 0, "podSelector", "matchLabels", LabelTaskHash) != h ||
		dig(eg[0], "to", 0, "podSelector", "matchLabels", LabelComponent) != ComponentProxy || len(dig(eg[0], "ports").([]any)) != 2 {
		t.Errorf("worker policy egress = %v", eg)
	}

	// Proxy policy: ingress only from own worker; egress DNS + public minus private + scope CIDRs.
	pp := f.obj("networkpolicies", "artex-p-"+h)
	if dig(pp, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", LabelTaskHash) != h ||
		dig(pp, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", LabelComponent) != ComponentWorker {
		t.Errorf("proxy policy ingress = %v", dig(pp, "spec", "ingress"))
	}
	peg := dig(pp, "spec", "egress").([]any)
	if dig(peg[0], "to", 0, "podSelector", "matchLabels", "k8s-app") != "kube-dns" {
		t.Errorf("proxy DNS rule = %v", peg[0])
	}
	except := dig(peg[1], "to", 0, "ipBlock", "except").([]any)
	if dig(peg[1], "to", 0, "ipBlock", "cidr") != "0.0.0.0/0" || len(except) != len(DefaultProxyDeniedCIDRs) {
		t.Errorf("proxy public rule = %v", peg[1])
	}
	var scope []string
	for _, blk := range dig(peg[2], "to").([]any) {
		scope = append(scope, dig(blk, "ipBlock", "cidr").(string))
	}
	if strings.Join(scope, ",") != "203.0.113.0/24,10.1.2.3/32" {
		t.Errorf("proxy scope rule = %v", scope)
	}

	// Per-task directories prepared for the mounts.
	for _, d := range []string{filepath.Join(b.cfg.WorkspaceRoot, taskID), filepath.Join(b.cfg.AuditRoot, taskID)} {
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			t.Errorf("dir %s not prepared: %v", d, err)
		}
	}
	if b.WorkerCount() != 1 {
		t.Fatalf("WorkerCount = %d", b.WorkerCount())
	}
}

func TestKubeScopeChangeRecreatesPods(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	req := execReq("true")
	req.ScopeDomains = []string{"a.example"}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	ip := dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP")
	mark := len(f.opsSnapshot())

	req.ScopeDomains = []string{"b.example"}
	req.ScopeCIDRs = []string{"198.51.100.0/24"}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	ops := strings.Join(f.opsSnapshot()[mark:], ",")
	if !strings.Contains(ops, "delete pods/artex-p-"+h) || !strings.Contains(ops, "create pods/artex-p-"+h) {
		t.Fatalf("proxy not recreated: %s", ops)
	}
	// The worker is replaced too, so the isolation probes run in a fresh one.
	if !strings.Contains(ops, "create pods/artex-w-"+h) || strings.Contains(ops, "services/") {
		t.Fatalf("worker kept or service touched on scope change: %s", ops)
	}
	if !strings.Contains(ops, "update networkpolicies/artex-p-"+h) {
		t.Fatalf("proxy policy not updated: %s", ops)
	}
	if penv := envOf(dig(f.obj("pods", "artex-p-"+h), "spec", "containers", 0)); penv["ARTEX_SCOPE_DOMAINS"] != "b.example" {
		t.Fatalf("proxy scope env = %v", penv)
	}
	if dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP") != ip {
		t.Fatal("service ClusterIP changed: worker proxy env would be stale")
	}
	peg := dig(f.obj("networkpolicies", "artex-p-"+h), "spec", "egress").([]any)
	if len(peg) != 3 || dig(peg[2], "to", 0, "ipBlock", "cidr") != "198.51.100.0/24" {
		t.Fatalf("proxy policy scope = %v", peg)
	}
}

func TestKubeRefusesForeignService(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	h := kubeTaskHash("t1")
	f.objs["services"]["artex-p-"+h] = map[string]any{
		"metadata": map[string]any{"name": "artex-p-" + h, "labels": map[string]any{"app": "evil"}},
		"spec":     map[string]any{"clusterIP": "10.43.9.9"},
	}
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "untrusted labels") {
		t.Fatalf("err = %v", err)
	}
	// The failed setup removes its own policies but never the foreign service.
	if f.count("pods")+f.count("networkpolicies") != 0 || f.obj("services", "artex-p-"+h) == nil {
		t.Fatal("pods created behind a foreign service, own policies left, or the foreign service deleted")
	}
}

func TestKubeRecoverAdoptsOnlyManagedPods(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "good", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A pod with runner labels whose annotation does not hash to its label, a pod with
	// an invalid task id, and an unlabelled pod: none may be adopted.
	f.objs["pods"]["artex-w-forged"] = map[string]any{"metadata": map[string]any{"name": "artex-w-forged",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: "0000000000000000"},
		"annotations": map[string]any{AnnotationTaskID: "victim"}}}
	f.objs["pods"]["artex-w-bad"] = map[string]any{"metadata": map[string]any{"name": "artex-w-bad",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("../x")},
		"annotations": map[string]any{AnnotationTaskID: "../x"}}}
	f.objs["pods"]["other"] = map[string]any{"metadata": map[string]any{"name": "other", "labels": map[string]any{"app": "x"}}}
	// Right labels and annotation, wrong name: not one of the runner's pods.
	f.objs["pods"]["evil"] = map[string]any{"metadata": map[string]any{"name": "evil",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("victim")},
		"annotations": map[string]any{AnnotationTaskID: "victim"}}}
	// A headless service ("None") never becomes the worker's proxy address.
	hh := kubeTaskHash("headless")
	lbl := map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: hh}
	f.objs["pods"]["artex-w-"+hh] = map[string]any{"metadata": map[string]any{"name": "artex-w-" + hh, "labels": lbl,
		"annotations": map[string]any{AnnotationTaskID: "headless"}}}
	f.objs["services"]["artex-p-"+hh] = map[string]any{"metadata": map[string]any{"name": "artex-p-" + hh, "labels": lbl},
		"spec": map[string]any{"clusterIP": "None"}}

	fresh := newTestKubeBackend(t, f, srv)
	n, err := fresh.Recover(ctx)
	if err != nil || n != 2 || fresh.tasks["headless"].proxyIP != "" {
		t.Fatalf("Recover = %d, %v, %+v", n, err, fresh.tasks)
	}
	kt := fresh.tasks["good"]
	h := kubeTaskHash("good")
	if kt == nil || kt.workerPod != "artex-w-"+h || kt.proxyPod != "artex-p-"+h || kt.proxyIP == "" || kt.scopeHash == "" || kt.verified {
		t.Fatalf("recovered task = %+v", kt)
	}
	// After recovery the first exec re-applies the policies (they may have been
	// removed while no runner watched) but keeps the pods; later execs change nothing.
	mark := len(f.opsSnapshot())
	for range 2 {
		if _, err := fresh.Exec(ctx, "good", execReq("true")); err != nil {
			t.Fatal(err)
		}
	}
	if ops := strings.Join(f.opsSnapshot()[mark:], ","); ops != "update networkpolicies/artex-w-"+h+",update networkpolicies/artex-p-"+h {
		t.Fatalf("exec after recover: %v", ops)
	}
	if err := fresh.Delete(ctx, "good"); err != nil {
		t.Fatal(err)
	}
}

func TestKubeDeleteRemovesPoliciesOnlyAfterPodsAreGone(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	f.podLinger = 3 // a deleted pod stays visible (terminating) for 3 GETs
	for _, id := range []string{"t1", "t2"} {
		if _, err := b.Exec(ctx, id, execReq("true")); err != nil {
			t.Fatal(err)
		}
	}
	mark := len(f.opsSnapshot())
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	ops := f.opsSnapshot()[mark:]
	firstPol, gone := -1, 0
	for i, op := range ops {
		if strings.HasPrefix(op, "gone pods/") {
			gone++
		}
		if strings.HasPrefix(op, "delete networkpolicies/") && firstPol < 0 {
			firstPol = i
			if gone != 2 {
				t.Fatalf("policy deleted while a pod still ran: %v", ops)
			}
		}
	}
	if firstPol < 0 || f.obj("networkpolicies", "artex-p-"+h) != nil || f.obj("pods", "artex-w-"+h) != nil {
		t.Fatalf("delete incomplete: %v", ops)
	}

	// A pod that cannot be deleted keeps its policies, and the task stays tracked.
	h2 := kubeTaskHash("t2")
	f.failDelete["artex-w-"+h2] = true
	err := b.Delete(ctx, "t2")
	if err == nil || strings.Contains(err.Error(), "etcd") {
		t.Fatalf("failed pod delete = %v (want error without the API body)", err)
	}
	if f.obj("networkpolicies", "artex-w-"+h2) == nil || f.obj("networkpolicies", "artex-p-"+h2) == nil || b.WorkerCount() != 1 {
		t.Fatal("policies removed although the worker pod is still running")
	}
	f.failDelete = map[string]bool{}
	if err := b.Delete(ctx, "t2"); err != nil {
		t.Fatal(err)
	}
	if f.count("pods")+f.count("services")+f.count("networkpolicies") != 0 {
		t.Fatalf("objects left: %v", f.opsSnapshot())
	}
	if err := b.Delete(ctx, "t2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete of nothing = %v", err)
	}
	b.mu.Lock()
	locks := len(b.locks)
	b.mu.Unlock()
	if locks != 0 {
		t.Fatalf("%d task locks left after Delete", locks)
	}
}

func TestKubeDeleteCleansUntrackedTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A runner that lost its state still finds the task's objects by label.
	fresh := newTestKubeBackend(t, f, srv)
	if err := fresh.Delete(context.Background(), "t1"); err != nil {
		t.Fatalf("delete of untracked but existing task = %v", err)
	}
	if f.count("pods")+f.count("services")+f.count("networkpolicies") != 0 {
		t.Fatal("objects left")
	}
}

func TestKubeApplyPolicyUpdatesWithResourceVersionOnlyOwnPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// The fake enforces the API server rule: an update without resourceVersion is 422.
	pol := b.workerPolicyObj("artex-w-"+h, &kubeTask{taskID: "t1", hash: h})
	if err := b.do(ctx, http.MethodPut, b.nsPath("networkpolicies")+"/artex-w-"+h, pol, nil); !isKubeStatus(err, http.StatusUnprocessableEntity) {
		t.Fatalf("PUT without resourceVersion = %v", err)
	}
	rv := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion")
	if err := b.applyPolicy(ctx, pol); err != nil {
		t.Fatalf("409 -> PUT: %v", err)
	}
	if got := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion"); got == rv {
		t.Fatal("policy not replaced")
	}

	// A same-named policy without the runner's labels is never overwritten, and the
	// failed setup leaves nothing of its own behind.
	h2 := kubeTaskHash("t2")
	f.mu.Lock()
	f.objs["networkpolicies"]["artex-p-"+h2] = map[string]any{
		"metadata": map[string]any{"name": "artex-p-" + h2, "labels": map[string]any{"app": "x"}, "resourceVersion": "1"},
		"spec":     map[string]any{"podSelector": map[string]any{"foreign": true}}}
	f.mu.Unlock()
	_, err := b.Exec(ctx, "t2", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "not managed by the runner") {
		t.Fatalf("foreign policy = %v", err)
	}
	if dig(f.obj("networkpolicies", "artex-p-"+h2), "spec", "podSelector", "foreign") != true || f.obj("networkpolicies", "artex-w-"+h2) != nil {
		t.Fatal("foreign policy replaced or own policy left behind")
	}
}

func TestKubeDeniedCIDRsExtendDefaults(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	cfg := newTestKubeBackend(t, f, srv).cfg
	cfg.ProxyDeniedCIDRs = []string{"198.51.100.7/24", "10.0.0.0/8"}
	nb, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join(append(slices.Clone(DefaultProxyDeniedCIDRs), "198.51.100.0/24"), ",")
	if got := strings.Join(nb.cfg.ProxyDeniedCIDRs, ","); got != want {
		t.Fatalf("denied CIDRs = %s\nwant %s", got, want)
	}
	cfg.ProxyDeniedCIDRs = []string{"fc00::/7"}
	if _, err := NewKubernetesBackend(cfg); err == nil {
		t.Fatal("IPv6 denied CIDR accepted")
	}
	// An empty label map must not select every pod in the DNS namespace.
	cfg.ProxyDeniedCIDRs, cfg.DNSPodLabels = nil, map[string]string{}
	if nb, err = NewKubernetesBackend(cfg); err != nil || nb.cfg.DNSPodLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("empty DNS labels: %v", err)
	}
}

func TestKubeExecRevalidatesAndIPv6Proxy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	req := execReq("true")
	req.Env = map[string]string{"LD_PRELOAD": "/workspace/x.so"}
	if _, err := b.Exec(context.Background(), "t1", req); !errors.Is(err, ErrBadRequest) || f.count("pods") != 0 {
		t.Fatalf("reserved env via Exec = %v", err)
	}
	if _, err := b.Exec(context.Background(), "../x", execReq("true")); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("invalid task id via Exec = %v", err)
	}
	if err := b.Delete(context.Background(), "../x"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("invalid task id via Delete = %v", err)
	}
	env := map[string]string{}
	for _, kv := range workerBaseEnv("fd00::1") {
		env[kv[0]] = kv[1]
	}
	if env["HTTP_PROXY"] != "http://[fd00::1]:3128" || env["ALL_PROXY"] != "socks5h://[fd00::1]:1080" {
		t.Fatalf("IPv6 proxy env = %v", env)
	}
}

func TestKubeExecTimeoutKillsWorker(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	var kills atomic.Int32
	f.mu.Lock()
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if argv[1] == "--kill-uid" {
			kills.Add(1)
			return "", "", 0
		}
		time.Sleep(150 * time.Millisecond)
		return "", "", 124
	}
	f.mu.Unlock()
	req := execReq("sh", "-c", "setsid sleep 999 &")
	req.TimeoutMS = 100
	res, err := b.Exec(ctx, "t1", req)
	if err != nil || !res.TimedOut || kills.Load() != 1 {
		t.Fatalf("wrapper timeout: res=%+v err=%v kills=%d", res, err, kills.Load())
	}
}

func TestKubeStaleKillSparesNewWorker(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	oldUID := b.getTask("t1").workerUID
	f.setPodPhase("artex-w-"+h, "Failed", false)
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	newUID := b.getTask("t1").workerUID
	f.mu.Lock()
	f.execFn = func(string, []string) (string, string, int) { return "", "survivors", 1 }
	execs := len(f.execs)
	f.mu.Unlock()
	mark := len(f.opsSnapshot())
	if err := b.killWorker(ctx, "t1", oldUID); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	execs = len(f.execs) - execs
	f.execFn = nil
	f.mu.Unlock()
	if len(f.opsSnapshot()) != mark || execs != 0 || dig(f.obj("pods", "artex-w-"+h), "metadata", "uid") != newUID {
		t.Fatal("kill for the old worker touched its replacement")
	}

	// Concurrent Kill and Exec on one task (run with -race).
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				_ = b.Kill(ctx, "t1")
			} else if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

func TestKubeFailedSetupLeavesNothing(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	f.podLinger = 2
	f.podMode["artex-w-"+kubeTaskHash("t1")] = "pull-error"
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err == nil {
		t.Fatal("setup succeeded")
	}
	for _, kind := range []string{"pods", "services", "networkpolicies"} {
		if n := f.count(kind); n != 0 {
			t.Errorf("%d %s left after failed setup: %v", n, kind, f.opsSnapshot())
		}
	}
	ops := strings.Join(f.opsSnapshot(), ",")
	if strings.Index(ops, "delete networkpolicies/") < strings.LastIndex(ops, "gone pods/") {
		t.Fatalf("policies removed before pods were gone: %s", ops)
	}
	b.mu.Lock()
	left := len(b.tasks) + len(b.locks)
	b.mu.Unlock()
	if left != 0 {
		t.Fatal("failed task still tracked")
	}
	if err := b.Delete(context.Background(), "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete after cleanup = %v", err)
	}
}

func TestKubeScopeCannotOpenClusterRanges(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	// Without ClusterCIDRs a private scope could cover pods, services or nodes:
	// such entries are dropped, public ones kept.
	req := execReq("true")
	req.ScopeCIDRs = []string{"10.0.0.0/8", "0.0.0.0/0", "203.0.113.0/24", "172.20.1.1", "fd00::/8"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	if got := envOf(dig(f.obj("pods", "artex-p-"+h), "spec", "containers", 0))["ARTEX_SCOPE_CIDRS"]; got != "203.0.113.0/24" {
		t.Fatalf("scope without cluster CIDRs = %q", got)
	}

	t.Setenv("KUBERNETES_SERVICE_HOST", "192.0.2.1")
	b = newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.ClusterCIDRs = []string{"10.42.0.0/16", "10.43.0.0/16"} })
	req.ScopeCIDRs = []string{"10.0.0.0/8", "0.0.0.0/0", "169.254.169.254"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	blocks := map[string]string{}
	for _, blk := range dig(f.obj("networkpolicies", "artex-p-"+h), "spec", "egress", 2, "to").([]any) {
		var ex []string
		for _, e := range dig(blk, "ipBlock", "except").([]any) {
			ex = append(ex, e.(string))
		}
		blocks[dig(blk, "ipBlock", "cidr").(string)] = strings.Join(ex, ",")
	}
	if len(blocks) != 2 || blocks["10.0.0.0/8"] != "10.42.0.0/16,10.43.0.0/16" ||
		!strings.Contains(blocks["0.0.0.0/0"], "169.254.0.0/16") || !strings.Contains(blocks["0.0.0.0/0"], "192.0.2.1/32") {
		t.Fatalf("scope blocks = %v", blocks)
	}
	never := envOf(dig(f.obj("pods", "artex-p-"+h), "spec", "containers", 0))["ARTEX_NEVER_CIDRS"]
	for _, want := range []string{"169.254.0.0/16", "10.42.0.0/16", "10.43.0.0/16", "192.0.2.1/32", "fd00:ec2::254/128"} {
		if !strings.Contains(never, want) {
			t.Errorf("ARTEX_NEVER_CIDRS %q lacks %s", never, want)
		}
	}

	// The proxy enforces the same list over its scope.
	pol, err := NewEgressPolicy("t1", []string{"in.example"}, []string{"10.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = mustParsePrefixes([]string{"10.43.0.0/16"})
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.43.0.9")}, nil
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "10.43.0.1"); err == nil {
		t.Error("proxy reached a never-reachable IP inside the scope")
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "in.example"); err == nil {
		t.Error("proxy reached a never-reachable IP through a scope domain")
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "10.1.2.3"); err != nil {
		t.Errorf("in-scope IP denied: %v", err)
	}
}

func TestKubeIsolationProbesMustFailToConnect(t *testing.T) {
	for _, tc := range []struct {
		probe func(argv []string) bool
		what  string
	}{
		{func(a []string) bool { return strings.Contains(strings.Join(a, " "), kubeProbePublicAddr) }, "worker egress deny"},
		{func(a []string) bool { return a[0] == "bash" }, "proxy deny of the API server"},
	} {
		f, srv := newFakeKubeAPI(t)
		b := newTestKubeBackend(t, f, srv)
		b.cfg.PodReadyTimeout = time.Second
		f.execFn = func(_ string, argv []string) (string, string, int) {
			if tc.probe(argv) {
				return "", "", 1 // connected: the deny is not in effect
			}
			return "", "", 0
		}
		if _, err := b.Exec(context.Background(), "t1", execReq("true")); err == nil || !strings.Contains(err.Error(), tc.what) {
			t.Fatalf("%s: err = %v", tc.what, err)
		}
		if f.count("pods")+f.count("networkpolicies") != 0 {
			t.Fatalf("%s: objects left after failed probe", tc.what)
		}
	}
}

func TestKubeQueuedExecDoesNotResurrectDeletedTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	unlock, _ := b.lockTask("t1") // stands in for a Delete in progress
	errc := make(chan error, 1)
	go func() {
		_, err := b.Exec(ctx, "t1", execReq("true"))
		errc <- err
	}()
	for queued := false; !queued; {
		time.Sleep(5 * time.Millisecond)
		b.mu.Lock()
		queued = b.locks["t1"].refs == 2
		b.mu.Unlock()
	}
	b.mu.Lock()
	b.locks["t1"].deletes++ // what Delete records on success
	b.mu.Unlock()
	unlock()
	if err := <-errc; !errors.Is(err, ErrNotFound) || f.count("pods") != 0 {
		t.Fatalf("exec queued behind Delete = %v, pods %d", err, f.count("pods"))
	}
	// A new exec after the Delete starts the task again.
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil || len(b.locks) != 0 {
		t.Fatalf("exec after delete = %v (locks %d)", err, len(b.locks))
	}
}

func TestKubeExecStreamErrorKillsWorker(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A frame over the read limit breaks the stream while the command may still
	// run: the worker is killed (kill-uid hits the same frame, so the pod goes).
	f.mu.Lock()
	f.preFrames = [][]byte{append([]byte{1}, make([]byte, kubeExecReadLimit+1)...)}
	f.mu.Unlock()
	if _, err := b.Exec(ctx, "t1", execReq("x")); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if !strings.Contains(strings.Join(f.opsSnapshot(), ","), "delete pods/artex-w-") {
		t.Fatalf("stream error did not kill the worker: %v", f.opsSnapshot())
	}
}
