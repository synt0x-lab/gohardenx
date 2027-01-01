//go:build measure

package gobreakx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	mysqlImage    = "mysql@sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902" // 8.4.13, as gobreakx uses it
	publicHost    = "events.example.test"                                                           // the secure image refuses every other one
	paymentSecret = "measurement-payment-0123456789abcdef"
)

// images are those of the release. Their digests are in its signed images_0.1.8.txt.
var images = map[string]string{
	"vulnerable": "ghcr.io/synt0x-lab/gobreakx@sha256:61d8add5ef75e7f6bc1663f2213c1698469494b4155d3cd80c570c6acc0c450f",
	"secure":     "ghcr.io/synt0x-lab/gobreakx-secure@sha256:7c50035276cf541aa43d5e03c269dce488d44da5d00b6ca0aaa1b21d7149747d",
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).Output()
	if err != nil {
		detail := ""
		if e, ok := err.(*exec.ExitError); ok {
			detail = string(e.Stderr)
		}
		t.Fatalf("docker %s: %v\n%s", args[0], err, detail)
	}
	return strings.TrimSpace(string(out))
}

// environment is one image with its own database.
type environment struct {
	proxy *httptest.Server // HTTPS in front of the application
	db    *database
	logs  func() ([]byte, error) // what the application wrote, from the start

	mu      sync.Mutex
	foreign map[string]int // answers to requests for another host, by route and status
}

// saw counts an answer of the application if the request was for another host.
func (e *environment) saw(res *http.Response) error {
	if res.Request.Host != publicHost {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.foreign[fmt.Sprintf("%s %s: %d", res.Request.Method, res.Request.URL.Path, res.StatusCode)]++
	}
	return nil
}

// answersToForeign returns what saw has counted.
func (e *environment) answersToForeign() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.foreign)
}

// start runs an image as the Compose file of gobreakx does: the application has no way
// out, and only a forwarder is published, on 127.0.0.1. Everything has a name of its own
// and is removed after the test.
func start(t *testing.T, image string) *environment {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "gohardenx-measure-" + hex.EncodeToString(b)

	// The application has no internet access, and the forwarder is in both networks.
	docker(t, "network", "create", "--internal", name)
	t.Cleanup(func() { docker(t, "network", "rm", name) })
	docker(t, "network", "create", name+"-edge")
	t.Cleanup(func() { docker(t, "network", "rm", name+"-edge") })
	run := func(alias string, args ...string) string {
		container := name + "-" + alias
		docker(t, append([]string{"run", "--detach", "--name", container, "--network", name, "--network-alias", alias, "--security-opt", "no-new-privileges:true"}, args...)...)
		t.Cleanup(func() { docker(t, "rm", "--force", "--volumes", container) })
		return container
	}
	hardened := []string{"--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp"}

	mysql := run("mysql", "--tmpfs", "/var/lib/mysql", "--env", "MYSQL_DATABASE=gobreakx", "--env", "MYSQL_USER=gobreakx", "--env", "MYSQL_PASSWORD=gobreakx",
		"--env", "MYSQL_ROOT_PASSWORD=gobreakx-root", mysqlImage)
	wait(t, "the database", func() bool {
		return exec.Command("docker", "exec", mysql, "mysql", "--host=127.0.0.1", "--user=gobreakx", "--password=gobreakx", "--execute=SELECT 1", "gobreakx").Run() == nil
	})
	run("partner", append(hardened, "--env", "PARTNER_NOTIFY_URL=http://app:8080/api/v1/payments/notify", "--env", "PARTNER_PAYMENT_SECRET="+paymentSecret,
		"--entrypoint", "/usr/local/bin/partnersim", "--no-healthcheck", image)...)
	app := run("app", append(hardened, "--tmpfs", "/var/lib/gobreakx:uid=65532,gid=65532,mode=0700", "--env", "GBX_ALLOW_REMOTE=1", "--env", "GBX_BASE_URL=https://"+publicHost,
		"--env", "GBX_DSN=gobreakx:gobreakx@tcp(mysql:3306)/gobreakx", "--env", "GBX_KEY=measurement-key-0123456789abcdefghij", // gitleaks:allow, made up for this container
		"--env", "GBX_PAYMENT_SECRET="+paymentSecret, "--env", "GBX_OUTBOUND_ALLOW=partner", "--env", "GBX_PARTNER_FEEDS=http://partner:8090/feeds/", image)...)

	edge := name + "-edge"
	docker(t, append(append([]string{"create", "--name", edge, "--network", name + "-edge", "--publish", "127.0.0.1::8080", "--security-opt", "no-new-privileges:true"}, hardened...),
		"--entrypoint", "/usr/local/bin/edgeproxy", "--no-healthcheck", image, "-map", ":8080=app:8080")...)
	t.Cleanup(func() { docker(t, "rm", "--force", "--volumes", edge) })
	docker(t, "network", "connect", name, edge)
	docker(t, "start", edge)
	address := docker(t, "port", edge, "8080/tcp")
	if !strings.HasPrefix(address, "127.0.0.1:") || strings.Contains(address, "\n") {
		t.Fatalf("published on %s, want 127.0.0.1 only", address)
	}
	wait(t, "the application", func() bool {
		r, err := http.NewRequest(http.MethodGet, "http://"+address+"/healthz", nil)
		if err != nil {
			return false
		}
		r.Host = publicHost
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	})

	env := inFrontOf(t, address)
	env.db = connect(t, mysql)
	env.logs = func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		var out, log bytes.Buffer
		cmd := exec.CommandContext(ctx, "docker", "logs", app)
		cmd.Stdout, cmd.Stderr = &out, &log // the image writes its log to the second one
		if err := cmd.Run(); err != nil {
			return nil, err
		}
		if out.Len() > 0 {
			return nil, errors.New("the application wrote to both streams, and their order is not known")
		}
		return log.Bytes(), nil
	}
	return env
}

// inFrontOf starts the proxy. It passes on the names that an attack sends, and counts the answers for other hosts.
func inFrontOf(t *testing.T, address string) *environment {
	t.Helper()
	target := &url.URL{Scheme: "http", Host: address}
	env := &environment{foreign: map[string]int{}}
	env.proxy = httptest.NewTLSServer(&httputil.ReverseProxy{ModifyResponse: env.saw, Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
		if h := r.In.Header["X-Forwarded-Host"]; h != nil { // an attack sends it, and the application must get it
			r.Out.Header["X-Forwarded-Host"] = h
		}
	}})
	t.Cleanup(env.proxy.Close)
	return env
}

func TestInFrontOf(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != publicHost {
			w.WriteHeader(http.StatusMisdirectedRequest)
		}
		_, _ = io.WriteString(w, r.Host+" "+r.Header.Get("X-Forwarded-Host"))
	}))
	defer app.Close()
	env := inFrontOf(t, app.Listener.Addr().String())
	for _, tt := range []struct{ host, forwarded string }{{publicHost, ""}, {"attacker.example", ""}, {"attacker.example", publicHost}} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, env.proxy.URL+"/a?b=c", nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Host = tt.host; tt.forwarded != "" {
			r.Header.Set("X-Forwarded-Host", tt.forwarded)
		}
		res, err := env.proxy.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if string(b) != tt.host+" "+tt.forwarded {
			t.Errorf("the application got %q, want %+v", b, tt)
		}
	}
	if got := env.answersToForeign(); len(got) != 1 || got["GET /a: 421"] != 2 {
		t.Errorf("counted %v, want two answers for a foreign host", got)
	}
}

func wait(t *testing.T, what string, ready func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if ready() {
			return
		}
	}
	t.Fatalf("%s did not start", what)
}

// database is one client of MySQL that stays open, because starting one for each object
// would take most of the time. So this needs no driver.
type database struct {
	mu  sync.Mutex
	in  io.WriteCloser
	out *bufio.Reader
}

func connect(t *testing.T, container string) *database {
	t.Helper()
	cmd := exec.Command("docker", "exec", "--interactive", container, "mysql", "--host=127.0.0.1", "--user=gobreakx", "--password=gobreakx",
		"--default-character-set=utf8mb4", "--batch", "--skip-column-names", "--unbuffered", "gobreakx")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	return &database{in: in, out: bufio.NewReader(out)}
}

// exec runs statements and returns the lines of their results. Every text in them must
// come from quote.
func (d *database) exec(format string, args ...any) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := fmt.Fprintf(d.in, format+";\nSELECT 'end of answer';\n", args...); err != nil {
		return nil, err
	}
	var lines []string
	for {
		line, err := d.out.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("the database refused a statement: %w", err)
		}
		if line = strings.TrimSuffix(line, "\n"); line == "end of answer" {
			return lines, nil
		}
		lines = append(lines, line)
	}
}

// insert returns the ID of the new row.
func (d *database) insert(format string, args ...any) (string, error) {
	lines, err := d.exec(format+"; SELECT LAST_INSERT_ID()", args...)
	if err != nil {
		return "", err
	}
	return lines[len(lines)-1], nil
}

func quote(s string) string { return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'" }
