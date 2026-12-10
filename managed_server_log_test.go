//go:build unix

package guard

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadLogTailKeepsWholeLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ansible.log")
	if err := os.WriteFile(path, []byte("first line\nсекунда\nthird\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := readLogTail(path, 1<<10); !ok || got != "first line\nсекунда\nthird\n" {
		t.Fatalf("full log: %q %v", got, ok)
	}
	// The cut lands inside the Cyrillic line; the tail restarts at the next line.
	if got, ok := readLogTail(path, 12); !ok || got != managedRunLogTrimmed+"third\n" {
		t.Fatalf("trimmed log: %q %v", got, ok)
	}
	if _, ok := readLogTail(filepath.Join(t.TempDir(), "missing"), 10); ok {
		t.Fatal("a missing log was read")
	}
}

func TestManagedServerRunLogIsLiveAndEncrypted(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "ansible")
	for _, name := range []string{"roles/common/tasks", "playbooks"} {
		if err := os.MkdirAll(filepath.Join(repo, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write("ansible/playbooks/nodes.yml", "- hosts: nodes\n  roles: [common]\n")
	write("identity", "private-ssh-key-for-test")
	write("ssh", "#!/bin/sh\nexit 0\n")
	write("ansible-playbook", `#!/bin/sh
test "$ANSIBLE_NOCOLOR" = True && test "$PYTHONUNBUFFERED" = 1 || exit 9
echo "TASK [common : Base packages] secret-marker"
i=0
while [ ! -e "${0%/*}/continue" ] && [ $i -lt 500 ]; do sleep 0.01; i=$((i+1)); done
echo "fatal: [dns-guard-server]: FAILED! => {\"msg\": \"Could not load a valid Grafana Cloud token\"}" >&2
exit 2
`)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("ANSIBLE_REPO_DIR", repo)
	t.Setenv("ANSIBLE_SSH_KEY", filepath.Join(dir, "identity"))
	previous := managedRunLogInterval
	managedRunLogInterval = 20 * time.Millisecond
	t.Cleanup(func() { managedRunLogInterval = previous })
	app, request := panelTestApp(t)
	app.s.exec(`INSERT INTO managed_servers (id,host,port,username,host_key,created_at,run_log) VALUES ('node','203.0.113.7',22,'root',?,?,?)`,
		managedServerTestHostKey, iso(time.Now()), app.s.cipher.encrypt([]byte("previous run")))
	readLog := func() (string, string) {
		t.Helper()
		got := request(http.MethodGet, "/api/servers/node/log")
		var body struct {
			RunStatus string `json:"run_status"`
			Log       string `json:"log"`
		}
		if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(got.Body.Bytes(), &body) != nil {
			t.Fatalf("log: %d %s", got.Code, got.Body)
		}
		return body.RunStatus, body.Log
	}
	if _, log := readLog(); log != "previous run" {
		t.Fatalf("stored log: %q", log)
	}
	if got := request(http.MethodGet, "/api/servers/missing/log"); got.Code != http.StatusNotFound {
		t.Fatalf("missing server log: %d", got.Code)
	}
	app.serverRuns.start("node", managedServerRunRequest{Playbook: "nodes.yml"})
	if status, log := readLog(); status != "running" || strings.Contains(log, "previous run") {
		t.Fatalf("a new run kept the previous log: %s %q", status, log)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, log := readLog()
		if status == "running" && strings.Contains(log, "TASK [common : Base packages]") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the running output was not shown: %s %q", status, log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	write("continue", "")
	for {
		status, log := readLog()
		if status == "failed" {
			want := "TASK [common : Base packages] secret-marker\nfatal: [dns-guard-server]: FAILED! => {\"msg\": \"Could not load a valid Grafana Cloud token\"}\n" +
				"DNS Guard: плейбук Ansible завершился с ошибкой (код 2)\n"
			if log != want {
				t.Fatalf("final log: %q", log)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the run did not finish: %s %q", status, log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	stored := app.s.one("SELECT run_log FROM managed_servers WHERE id='node'")
	if strings.Contains(str(stored["run_log"]), "secret-marker") {
		t.Fatal("the run log was stored in plain text")
	}
	if list := request(http.MethodGet, "/api/servers"); strings.Contains(list.Body.String(), "run_log") {
		t.Fatalf("the server list exposed the log: %s", list.Body)
	}
}
