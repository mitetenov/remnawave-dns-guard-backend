//go:build unix

package guard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestManagedServerPlaybookRunWithTemplate(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "ansible")
	for _, name := range []string{"roles/common/tasks", "playbooks", "inventory/group_vars", "files/nodes"} {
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
	write("ansible/inventory/group_vars/all.yml", "shared: all\n")
	write("ansible/inventory/group_vars/nodes.yml", "nginx_node_domain: node.example.com\n")
	write("ansible/inventory/group_vars/README.md", "not variables\n")
	write("ansible/playbooks/nodes.yml", "- name: Nodes\n  hosts: nodes\n  roles: [common]\n")
	write("ansible/playbooks/ssl_nodes.yml", "- hosts: nodes:nodes_wl:!retired:&active\n  roles: [common]\n")
	write("ansible/playbooks/site.yml", "- ansible.builtin.import_playbook: nodes.yml\n- import_playbook: ssl_nodes.yml\n- hosts: [main]\n  tasks: []\n")
	write("ansible/playbooks/everything.yaml", "- hosts: all\n  tasks: []\n")
	write("ansible/playbooks/local.yml", "- hosts: localhost\n  tasks: []\n")
	write("ansible/playbooks/escape.yml", "- import_playbook: ../outside.yml\n")
	write("ansible/playbooks/broken.yml", "hosts: nodes\n")
	write("ansible/playbooks/notes.txt", "- hosts: nodes\n")
	write("identity", "private-ssh-key-for-test")
	write("ssh", "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"${0%/*}/ssh-args\"\n")
	write("ansible-playbook", `#!/bin/sh
set -eu
: > "$PWD/cm-0123abcd"
printf '%s\n' "$@" > "${0%/*}/run-args"
cp "$PWD/inventory.yml" "${0%/*}/run-inventory.json"
ls "$PWD/group_vars" > "${0%/*}/run-group-vars"
test ! -e "$PWD/vars.json"
# known_hosts tasks without path write to ~/.ssh/known_hosts and do not create the directory.
test "$HOME" -ef "$PWD"
: > "$HOME/.ssh/known_hosts"
`)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("ANSIBLE_REPO_DIR", repo)
	t.Setenv("ANSIBLE_SSH_KEY", filepath.Join(dir, "identity"))
	app, _ := panelTestApp(t)
	send := func(method, path string, data any) *httptest.ResponseRecorder {
		t.Helper()
		var body *strings.Reader
		if data == nil {
			body = strings.NewReader("")
		} else {
			raw, err := json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			body = strings.NewReader(string(raw))
		}
		r := httptest.NewRequest(method, path, body)
		r.Header.Set("X-Requested-With", "DNSGuard")
		r.AddCookie(&http.Cookie{Name: "dns_guard_session", Value: "test-session"})
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, r)
		return w
	}

	listed := send(http.MethodGet, "/api/servers/playbooks", nil)
	var playbooks []managedPlaybook
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &playbooks) != nil {
		t.Fatalf("playbooks: %d %s", listed.Code, listed.Body)
	}
	want := []managedPlaybook{
		{Name: "everything.yaml", Groups: []string{}},
		{Name: "nodes.yml", Groups: []string{"nodes"}},
		{Name: "site.yml", Groups: []string{"main", "nodes", "nodes_wl"}},
		{Name: "ssl_nodes.yml", Groups: []string{"nodes", "nodes_wl"}},
	}
	if !reflect.DeepEqual(playbooks, want) || listed.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("playbooks: %+v", playbooks)
	}

	const secret = "finland-secret-key-value"
	for _, invalid := range []row{
		{"name": "", "variables": "a: 1"},
		{"name": "Empty", "variables": ""},
		{"name": "Jinja", "variables": `domain: "{{ lookup('pipe', 'id') }}"`},
		{"name": "Connection", "variables": "ansible_port: 2222"},
	} {
		if got := send(http.MethodPost, "/api/ansible/templates", invalid); got.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid template %v: %d %s", invalid, got.Code, got.Body)
		}
	}
	created := send(http.MethodPost, "/api/ansible/templates", row{"name": " Finland node ",
		"variables": "nginx_node_domain: fi.example.com\r\nstack_node_secret_key: " + secret + "\r\nstack_files_src: files/nodes\r\n"})
	var template row
	if created.Code != http.StatusOK || json.Unmarshal(created.Body.Bytes(), &template) != nil || template["name"] != "Finland node" ||
		!strings.Contains(str(template["variables"]), secret) || strings.Contains(str(template["variables"]), "\r") {
		t.Fatalf("create template: %d %s", created.Code, created.Body)
	}
	if stored := app.s.one("SELECT variables FROM ansible_templates"); strings.Contains(str(stored["variables"]), secret) {
		t.Fatal("template variables were stored in plain text")
	}
	if got := send(http.MethodPost, "/api/ansible/templates", row{"name": "FINLAND NODE", "variables": "a: 1"}); got.Code != http.StatusConflict {
		t.Fatalf("duplicate template: %d %s", got.Code, got.Body)
	}
	other := send(http.MethodPost, "/api/ansible/templates", row{"name": "Another", "variables": "a: 1"})
	var otherTemplate row
	if other.Code != http.StatusOK || json.Unmarshal(other.Body.Bytes(), &otherTemplate) != nil {
		t.Fatalf("second template: %d %s", other.Code, other.Body)
	}
	if got := send(http.MethodPut, "/api/ansible/templates/"+str(otherTemplate["id"]), row{"name": "finland node", "variables": "a: 1"}); got.Code != http.StatusConflict {
		t.Fatalf("rename to an existing name: %d %s", got.Code, got.Body)
	}
	id := str(template["id"])
	updated := send(http.MethodPut, "/api/ansible/templates/"+id, row{"name": "Finland",
		"variables": "nginx_node_domain: fi.example.com\nstack_node_secret_key: " + secret + "\nnodes_warp_native: false\n"})
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"name":"Finland"`) {
		t.Fatalf("update template: %d %s", updated.Code, updated.Body)
	}
	list := send(http.MethodGet, "/api/ansible/templates", nil)
	if list.Code != http.StatusOK || list.Header().Get("Cache-Control") != "no-store" ||
		strings.Index(list.Body.String(), `"Another"`) > strings.Index(list.Body.String(), `"Finland"`) {
		t.Fatalf("list templates: %d %s", list.Code, list.Body)
	}
	if got := send(http.MethodDelete, "/api/ansible/templates/"+str(otherTemplate["id"]), nil); got.Code != http.StatusOK {
		t.Fatalf("delete template: %d %s", got.Code, got.Body)
	}
	if got := send(http.MethodDelete, "/api/ansible/templates/"+str(otherTemplate["id"]), nil); got.Code != http.StatusNotFound {
		t.Fatalf("delete missing template: %d %s", got.Code, got.Body)
	}

	app.s.exec(`INSERT INTO managed_servers (id,host,port,username,host_key,created_at) VALUES ('node','203.0.113.7',2200,'root',?,?)`,
		managedServerTestHostKey, iso(time.Now()))
	for _, invalid := range []row{
		{},
		{"role": "common", "playbook": "nodes.yml"},
		{"role": "common", "group": "nodes"},
		{"playbook": "local.yml"},
		{"playbook": "../nodes.yml"},
		{"playbook": "ssl_nodes.yml"},
		{"playbook": "ssl_nodes.yml", "group": "main"},
		{"playbook": "everything.yaml", "group": "nodes"},
		{"playbook": "nodes.yml", "variables": "ansible_user: admin"},
	} {
		if got := send(http.MethodPost, "/api/servers/node/ansible", invalid); got.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid run %v: %d %s", invalid, got.Code, got.Body)
		}
	}
	if got := send(http.MethodPost, "/api/servers/node/ansible", row{"playbook": "nodes.yml", "template_id": "missing"}); got.Code != http.StatusNotFound {
		t.Fatalf("missing template: %d %s", got.Code, got.Body)
	}
	started := send(http.MethodPost, "/api/servers/node/ansible", row{"playbook": "nodes.yml", "template_id": id, "variables": "nodes_warp_native: true\nextra: 1\n"})
	if started.Code != http.StatusOK || !strings.Contains(started.Body.String(), `"playbook":"nodes.yml"`) ||
		!strings.Contains(started.Body.String(), `"inventory_group":"nodes"`) || !strings.Contains(started.Body.String(), `"template_name":"Finland"`) ||
		!strings.Contains(started.Body.String(), `"role":null`) || strings.Contains(started.Body.String(), secret) {
		t.Fatalf("start playbook: %d %s", started.Code, started.Body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		server := app.s.one("SELECT run_status,run_error FROM managed_servers WHERE id='node'")
		if server["run_status"] == "complete" {
			break
		}
		if server["run_status"] == "failed" || time.Now().After(deadline) {
			t.Fatalf("playbook run: %v", server)
		}
		time.Sleep(10 * time.Millisecond)
	}
	args, err := os.ReadFile(filepath.Join(dir, "run-args"))
	if err != nil || !strings.HasSuffix(string(args), "--\n"+filepath.Join(repo, "playbooks", "nodes.yml")+"\n") ||
		strings.Contains(string(args), "--extra-vars") || !strings.Contains(string(args), "--limit\ndns-guard-server\n") {
		t.Fatalf("ansible-playbook arguments: %q, %v", args, err)
	}
	groupVars, err := os.ReadFile(filepath.Join(dir, "run-group-vars"))
	if err != nil || string(groupVars) != "all.yml\nnodes.yml\n" {
		t.Fatalf("group_vars: %q, %v", groupVars, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "run-inventory.json"))
	var inventory struct {
		All struct {
			Children map[string]struct {
				Hosts map[string]row `json:"hosts"`
			} `json:"children"`
		} `json:"all"`
	}
	if err != nil || json.Unmarshal(raw, &inventory) != nil {
		t.Fatalf("inventory: %s, %v", raw, err)
	}
	host := inventory.All.Children["nodes"].Hosts[managedServerHostAlias]
	sshArgs := str(host["ansible_ssh_args"])
	if !strings.HasPrefix(sshArgs, "-o ControlMaster=auto -o ControlPath=/tmp/dns-guard-ansible-") ||
		!strings.Contains(sshArgs, "/cm-%C -o ControlPersist=60s ") || strings.Contains(sshArgs, "ControlPath=none") {
		t.Fatalf("Ansible SSH options do not share one connection per run: %s", sshArgs)
	}
	closed, err := os.ReadFile(filepath.Join(dir, "ssh-args"))
	if err != nil || !strings.Contains(string(closed), "-o\nControlPath=/tmp/dns-guard-ansible-") ||
		!strings.Contains(string(closed), "/cm-0123abcd\n-O\nexit\n"+managedServerHostAlias+"\n") {
		t.Fatalf("the run did not stop its SSH master connection: %q, %v", closed, err)
	}
	for name, value := range map[string]any{
		"nginx_node_domain": "fi.example.com", "stack_node_secret_key": secret, "nodes_warp_native": true, "extra": float64(1),
		"ansible_host": "203.0.113.7", "ansible_port": float64(2200), "ansible_user": "root", "node_initial_ssh_port": float64(2200),
		"stack_files_playbook_dir": filepath.Join(repo, "files"), "dns_guard_agent_id": "203.0.113.7",
	} {
		if !reflect.DeepEqual(host[name], value) {
			t.Fatalf("inventory host variable %s = %#v, want %#v (%s)", name, host[name], value, raw)
		}
	}
	for _, name := range []string{"ssl_bootstrap_strategy", "ssl_certbot_cloudflare_api_token", "grafana_cloud_prometheus_token", "grafana_cloud_loki_token"} {
		if _, set := host[name]; set {
			t.Fatalf("DNS Guard set %s instead of leaving it to the repository: %s", name, raw)
		}
	}

	if got := send(http.MethodPost, "/api/servers/node/ansible", row{"playbook": "everything.yaml", "variables": "node_initial_ssh_port: 22\n"}); got.Code != http.StatusOK ||
		!strings.Contains(got.Body.String(), `"inventory_group":null`) || !strings.Contains(got.Body.String(), `"template_name":null`) {
		t.Fatalf("start playbook without a group: %d %s", got.Code, got.Body)
	}
	deadline = time.Now().Add(5 * time.Second)
	for app.s.one("SELECT run_status FROM managed_servers WHERE id='node'")["run_status"] != "complete" {
		if time.Now().After(deadline) {
			t.Fatal("the second playbook run did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	raw, err = os.ReadFile(filepath.Join(dir, "run-inventory.json"))
	var ungrouped struct {
		All struct {
			Hosts map[string]row `json:"hosts"`
		} `json:"all"`
	}
	if err != nil || json.Unmarshal(raw, &ungrouped) != nil || ungrouped.All.Hosts[managedServerHostAlias]["node_initial_ssh_port"] != float64(22) {
		t.Fatalf("ungrouped inventory: %s, %v", raw, err)
	}

	if got := send(http.MethodPost, "/api/servers/node/ansible", row{"playbook": "everything.yaml", "variables": "ssl_bootstrap_strategy: webroot\ndns_guard_agent_id: br00-sweden\n"}); got.Code != http.StatusOK {
		t.Fatalf("start playbook with webroot: %d %s", got.Code, got.Body)
	}
	deadline = time.Now().Add(5 * time.Second)
	for app.s.one("SELECT run_status FROM managed_servers WHERE id='node'")["run_status"] != "complete" {
		if time.Now().After(deadline) {
			t.Fatal("the webroot playbook run did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	raw, err = os.ReadFile(filepath.Join(dir, "run-inventory.json"))
	ungrouped.All.Hosts = nil
	if err != nil || json.Unmarshal(raw, &ungrouped) != nil || ungrouped.All.Hosts[managedServerHostAlias]["ssl_bootstrap_strategy"] != "webroot" ||
		ungrouped.All.Hosts[managedServerHostAlias]["dns_guard_agent_id"] != "br00-sweden" {
		t.Fatalf("run variables did not reach the inventory: %s, %v", raw, err)
	}
}

func TestManagedServerAgentIDFromAddress(t *testing.T) {
	for host, want := range map[string]string{
		"203.0.113.7":            "203.0.113.7",
		"bridge.example.com":     "bridge.example.com",
		"2001:db8::1":            "2001-db8--1",
		strings.Repeat("a", 120): strings.Repeat("a", 100),
	} {
		got := managedServerAgentID(host)
		if got != want || !agentPattern.MatchString(got) {
			t.Fatalf("managedServerAgentID(%q) = %q, want %q", host, got, want)
		}
	}
}
