package sandbox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKubeConfigFromEnv(t *testing.T) {
	t.Setenv("ARTEX_KUBE_DATA_CLAIM", "data")
	t.Setenv("ARTEX_KUBE_NAMESPACE", "ns1")
	t.Setenv("ARTEX_KUBE_DNS_LABELS", "k8s-app=kube-dns,tier=dns")
	t.Setenv("ARTEX_KUBE_PROXY_DENIED_CIDRS", "10.0.0.0/8, 192.168.1.7/16")
	t.Setenv("ARTEX_KUBE_POD_READY_TIMEOUT", "45s")
	t.Setenv("ARTEX_KUBE_IMAGE_PULL_POLICY", "Never")
	t.Setenv("ARTEX_KUBE_RUNTIME_CLASS", "gvisor")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataClaim != "data" || cfg.Namespace != "ns1" || cfg.ImagePullPolicy != "Never" || cfg.RuntimeClassName != "gvisor" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.DNSPodLabels["tier"] != "dns" || cfg.DNSPodLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("dns labels = %v", cfg.DNSPodLabels)
	}
	if strings.Join(cfg.ProxyDeniedCIDRs, " ") != "10.0.0.0/8 192.168.0.0/16" {
		t.Fatalf("denied CIDRs not masked: %v", cfg.ProxyDeniedCIDRs)
	}
	if cfg.PodReadyTimeout != 45*time.Second {
		t.Fatalf("timeout = %v", cfg.PodReadyTimeout)
	}

	for k, v := range map[string]string{
		"ARTEX_KUBE_PROXY_DENIED_CIDRS": "not-a-cidr",
		"ARTEX_KUBE_DNS_LABELS":         "novalue",
		"ARTEX_KUBE_POD_READY_TIMEOUT":  "-1s",
		"ARTEX_KUBE_IMAGE_PULL_POLICY":  "Sometimes",
	} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := KubeConfigFromEnv(); err == nil {
				t.Fatalf("%s=%q accepted", k, v)
			}
		})
	}
	t.Run("ipv6 denied cidr", func(t *testing.T) {
		t.Setenv("ARTEX_KUBE_PROXY_DENIED_CIDRS", "fc00::/7")
		if _, err := KubeConfigFromEnv(); err == nil {
			t.Fatal("IPv6 prefix accepted inside the 0.0.0.0/0 ipBlock")
		}
	})
}

func TestKubeTaskNamesAreValidForAnyTaskID(t *testing.T) {
	for _, id := range []string{"a", "Task_ABC.1-x", strings.Repeat("Z", 64), "0.-_"} {
		if err := ValidateTaskID(id); err != nil {
			continue
		}
		h := kubeTaskHash(id)
		for _, n := range []string{"artex-w-" + h, "artex-p-" + h} {
			if !dnsLabelRE.MatchString(n) {
				t.Errorf("task %q -> name %q is not a DNS-1035 label", id, n)
			}
		}
	}
	if kubeTaskHash("a") == kubeTaskHash("A") {
		t.Fatal("task hash is case-insensitive: distinct tasks would share pods")
	}
}

func TestKubePinNodeAndWorkerLimits(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PinNode = "k3d-artex-server-0"
	b.cfg.WorkerCPULimit, b.cfg.WorkerMemoryLimit = "500m", "1Gi"
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	for _, name := range []string{"artex-w-" + h, "artex-p-" + h} {
		term := dig(f.obj("pods", name), "spec", "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms", 0, "matchFields", 0)
		if dig(term, "key") != "metadata.name" || dig(term, "operator") != "In" || dig(term, "values", 0) != "k3d-artex-server-0" {
			t.Errorf("%s node affinity = %v", name, term)
		}
	}
	lim := dig(f.obj("pods", "artex-w-"+h), "spec", "containers", 0, "resources", "limits")
	if dig(lim, "cpu") != "500m" || dig(lim, "memory") != "1Gi" {
		t.Errorf("worker limits = %v", lim)
	}
	// Without PinNode there is no affinity at all.
	f2, srv2 := newFakeKubeAPI(t)
	b2 := newTestKubeBackend(t, f2, srv2)
	if _, err := b2.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if a := dig(f2.obj("pods", "artex-w-"+h), "spec", "affinity"); a != nil {
		t.Errorf("unpinned worker has affinity %v", a)
	}
}

func TestKubeExecReusesTaskAndReportsExitCodes(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	creates := len(f.opsSnapshot())

	f.execFn = func(string, []string) (string, string, int) { return "", "boom", 3 }
	res, err := b.Exec(ctx, "t1", execReq("false"))
	if err != nil || res.ExitCode != 3 || res.Stderr != "boom" || res.TimedOut {
		t.Fatalf("nonzero exit: res=%+v err=%v", res, err)
	}
	// A 124 returned before timeout_ms is the command's own exit code.
	f.execFn = func(string, []string) (string, string, int) { return "", "timeout", 124 }
	res, err = b.Exec(ctx, "t1", execReq("timeout", "1", "x"))
	if err != nil || res.ExitCode != 124 || res.TimedOut {
		t.Fatalf("fast 124: res=%+v err=%v", res, err)
	}
	if got := len(f.opsSnapshot()); got != creates {
		t.Fatalf("second exec mutated cluster: %v", f.opsSnapshot()[creates:])
	}
	f.execFn = func(string, []string) (string, string, int) { return "", "", -1 }
	if _, err := b.Exec(ctx, "t1", execReq("x")); err == nil {
		t.Fatal("exec failure status (no exit code) not reported as error")
	}
}

func TestKubeExecTruncatesOutput(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	big := strings.Repeat("A", MaxOutputBytes+100*1024)
	f.execFn = func(string, []string) (string, string, int) { return big, "small", 0 }
	res, err := b.Exec(context.Background(), "t1", execReq("cat", "big"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != MaxOutputBytes || !res.Truncated || res.Stderr != "small" {
		t.Fatalf("stdout=%d truncated=%v stderr=%q", len(res.Stdout), res.Truncated, res.Stderr)
	}
}

func TestKubeWaitsForNetworkPolicyToApply(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	var probes atomic.Int32
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if strings.Contains(strings.Join(argv, " "), "/dev/tcp/10.") {
			// The CNI has not programmed the policy yet for the first few probes.
			if probes.Add(1) <= 3 {
				return "", "connection refused", 1
			}
		}
		return "ok", "", 0
	}
	res, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err != nil || res.Stdout != "ok" {
		t.Fatalf("exec = %+v, %v", res, err)
	}
	if probes.Load() != 4 {
		t.Fatalf("worker probe attempts = %d, want 4", probes.Load())
	}
}

func TestKubeNetworkNeverReadyFails(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 1500 * time.Millisecond
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if argv[0] == "getent" {
			return "", "", 2 // DNS blocked: the proxy policy never applied
		}
		return "", "", 0
	}
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "proxy to cluster DNS") {
		t.Fatalf("err = %v", err)
	}
	if b.WorkerCount() != 0 {
		t.Fatal("task registered although its network never came up")
	}
}

func TestKubeRecreatesDeadWorker(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	f.setPodPhase("artex-w-"+h, "Failed", false)
	mark := len(f.opsSnapshot())
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// Policies are re-asserted (repairing any tampering) before the pod returns;
	// the proxy and the service are left alone.
	ops := strings.Join(f.opsSnapshot()[mark:], ",")
	want := "update networkpolicies/artex-w-" + h + ",update networkpolicies/artex-p-" + h +
		",delete pods/artex-w-" + h + ",create pods/artex-w-" + h
	if ops != want {
		t.Fatalf("ops\n got %s\nwant %s", ops, want)
	}
}

func TestKubeImagePullErrorFailsFast(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 30 * time.Second
	f.podMode["artex-w-"+kubeTaskHash("t1")] = "pull-error"
	start := time.Now()
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "ImagePullBackOff") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("pull error waited for the full readiness timeout")
	}
	if b.WorkerCount() != 0 {
		t.Fatal("failed task tracked as a worker")
	}
}

func TestKubePodReadyTimeout(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 700 * time.Millisecond
	f.podMode["artex-p-"+kubeTaskHash("t1")] = "pending"
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("err = %v", err)
	}
}

func TestKubeKill(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if err := b.Kill(ctx, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kill unknown = %v", err)
	}
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	f.execFn = nil
	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lastExec(), " "); got != "/usr/local/bin/artex-exec-wrap --kill-uid 10001" {
		t.Fatalf("kill argv = %q", got)
	}
	if f.obj("pods", "artex-w-"+h) == nil {
		t.Fatal("successful kill-uid removed the worker")
	}

	// kill-uid fails: fall back to deleting the worker pod; next exec recreates it.
	f.execFn = func(string, []string) (string, string, int) { return "", "survivors", 1 }
	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if f.obj("pods", "artex-w-"+h) != nil {
		t.Fatal("worker pod survived a failed kill-uid")
	}
	if f.obj("pods", "artex-p-"+h) == nil {
		t.Fatal("proxy pod removed by Kill")
	}
	f.execFn = nil
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if f.obj("pods", "artex-w-"+h) == nil {
		t.Fatal("worker not recreated after kill fallback")
	}
}

func TestKubeExecCancelKillsTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var killed atomic.Bool
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if len(argv) > 1 && argv[1] == "--kill-uid" {
			killed.Store(true)
			return "", "", 0
		}
		<-release
		return "", "", 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := b.Exec(ctx, "t1", execReq("sleep", "100"))
	close(release)
	if err == nil {
		t.Fatal("cancelled exec returned no error")
	}
	if !killed.Load() {
		t.Fatal("cancelled exec did not kill the task's processes")
	}
}

func TestKubeDelete(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if err := b.Delete(ctx, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete unknown = %v", err)
	}
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, "t2", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	h1, h2 := kubeTaskHash("t1"), kubeTaskHash("t2")
	for _, kind := range []string{"pods", "services", "networkpolicies"} {
		for _, pfx := range []string{"artex-w-", "artex-p-"} {
			if f.obj(kind, pfx+h1) != nil {
				t.Errorf("%s/%s%s survived Delete", kind, pfx, h1)
			}
		}
	}
	if f.obj("pods", "artex-w-"+h2) == nil || f.obj("networkpolicies", "artex-w-"+h2) == nil {
		t.Fatal("Delete removed another task's objects")
	}
	// Policies go after pods: no window where a pod exists without its policy.
	ops := f.opsSnapshot()
	lastPod, firstPol := -1, len(ops)
	for i, op := range ops {
		if strings.HasPrefix(op, "delete pods/") && strings.HasSuffix(op, h1) {
			lastPod = i
		}
		if strings.HasPrefix(op, "delete networkpolicies/") && i < firstPol {
			firstPol = i
		}
	}
	if lastPod > firstPol {
		t.Fatalf("policy deleted before pod: %v", ops)
	}
	if _, err := os.Stat(filepath.Join(b.cfg.WorkspaceRoot, "t1")); err != nil {
		t.Fatalf("workspace removed by Delete: %v", err)
	}
	if b.WorkerCount() != 1 {
		t.Fatalf("WorkerCount = %d", b.WorkerCount())
	}
}

func TestKubeConcurrentExecSameTaskCreatesOnce(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	creates := 0
	for _, op := range f.opsSnapshot() {
		if strings.HasPrefix(op, "create pods/") || strings.HasPrefix(op, "delete pods/") {
			creates++
		}
	}
	if creates != 2 {
		t.Fatalf("pod create/delete ops = %d: %v", creates, f.opsSnapshot())
	}
}

func TestKubePingAndRunnerHealth(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if err := b.Ping(context.Background()); err != nil {
		t.Fatalf("ping: %v", err)
	}
	f.failPing.Store(true)
	if err := b.Ping(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("ping with RBAC denied = %v, want ErrDockerUnavailable", err)
	}

	rs, err := NewRunnerServer("tok", "v", b)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(rs.Handler())
	defer h.Close()
	get := func() int {
		req, _ := http.NewRequest(http.MethodGet, h.URL+"/v1/health", nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != http.StatusConflict {
		t.Fatalf("health with API denied = %d", code)
	}
	f.failPing.Store(false)
	if code := get(); code != http.StatusOK {
		t.Fatalf("health = %d", code)
	}
}

func TestKubeRunnerHTTPEndToEnd(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	rs, _ := NewRunnerServer("tok", "v", b)
	h := httptest.NewServer(rs.Handler())
	defer h.Close()
	c := NewClient(h.URL, "tok")
	ctx := context.Background()
	f.execFn = func(_ string, argv []string) (string, string, int) { return "out:" + argv[len(argv)-1], "", 0 }
	res, err := c.Exec(ctx, "Task.HTTP", ExecRequest{Argv: []string{"echo", "x"}})
	if err != nil || res.Stdout != "out:x" {
		t.Fatalf("exec via client = %+v, %v", res, err)
	}
	if _, err := c.Exec(ctx, "Task.HTTP", ExecRequest{Argv: []string{"x"}, Workdir: "/etc"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("workdir escape = %v", err)
	}
	if _, err := c.Exec(ctx, "Task.HTTP", ExecRequest{Argv: []string{"x"}, Env: map[string]string{"AWS_SECRET": "x"}}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("forbidden env = %v", err)
	}
	if _, err := c.Kill(ctx, "Task.HTTP"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Delete(ctx, "Task.HTTP"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Delete(ctx, "Task.HTTP"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
}

func TestKubeAPIUnauthorizedIsUnavailable(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if err := os.WriteFile(b.cfg.TokenPath, []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Ping(context.Background()); !IsUnavailable(err) {
		t.Fatalf("ping with bad token = %v", err)
	}
	// Token is re-read per request: rotating it back restores access.
	if err := os.WriteFile(b.cfg.TokenPath, []byte(f.token), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Ping(context.Background()); err != nil {
		t.Fatalf("ping after token rotation: %v", err)
	}
}
