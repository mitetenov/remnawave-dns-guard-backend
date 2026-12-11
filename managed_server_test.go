//go:build unix

package guard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const managedServerTestHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestManagedServerEnrollmentAndRoleRun(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "ansible")
	for _, name := range []string{"ansible/roles/setup/tasks", "ansible/roles/documents", "ansible/inventory/group_vars", "ansible/files/nodes", "ansible/secrets", "home/.ssh"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write("home/.ssh/authorized_keys", "existing-key")
	write("identity", "private-ssh-key-for-test")
	write("ansible/inventory/group_vars/all.yml", "role_default: common\n")
	write("ansible/secrets/cloudflare.yml", "$ANSIBLE_VAULT;1.1;AES256\n6161\n")
	write("ssh-keyscan", "#!/bin/sh\nprintf '%s\\n' 'host.example "+managedServerTestHostKey+"'\n")
	write("ssh-keygen", "#!/bin/sh\nprintf '%s\\n' '"+managedServerTestHostKey+"'\n")
	write("ssh", `#!/bin/sh
set -eu
mode=
for arg do
 case "$arg" in
  BatchMode=*) mode=${arg#BatchMode=} ;;
  StrictHostKeyChecking=yes) strict=yes ;;
  UserKnownHostsFile=*) known_hosts=${arg#UserKnownHostsFile=} ;;
  PreferredAuthentications=*) auth=${arg#PreferredAuthentications=} ;;
 esac
 task=$arg
done
test "$strict" = yes
grep -Fq 'dns-guard-server ssh-ed25519' "$known_hosts"
# A reinstalled server presents another host key.
if [ -f "${0%/*}/server-host-key" ]; then grep -Fqx "dns-guard-server $(cat "${0%/*}/server-host-key")" "$known_hosts"; fi
export HOME=${0%/*}/home
case "$mode" in
 no)
  test "$auth" = password,keyboard-interactive
  test "$("$SSH_ASKPASS")" = ' one-time password `+"`"+` $ '
  exec sh -c "$task"
  ;;
 yes)
  test "$auth" = publickey
  test "$task" = true
  test -z "${SSH_ASKPASS-}"
  grep -Fq ssh-ed25519 "$HOME/.ssh/authorized_keys"
  ;;
 *) exit 1 ;;
esac
`)
	write("ansible-playbook", `#!/bin/sh
set -eu
test -z "${SSH_ASKPASS-}"
test -z "${APP_SECRET-}"
cp "$PWD/vars.json" "${0%/*}/run-vars.json"
for playbook do :; done
case "$playbook" in */playbooks/role.yml) ;; *) exit 1 ;; esac
test -f "${playbook%/*}/../secrets/cloudflare.yml"
cp "$PWD/group_vars/all.yml" "${0%/*}/run-group-vars.yml"
`)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("ANSIBLE_REPO_DIR", repo)
	t.Setenv("ANSIBLE_SSH_KEY", filepath.Join(dir, "identity"))
	t.Setenv("APP_SECRET", "must not enter the Ansible process")
	app, request := panelTestApp(t)
	app.s.set(ansibleVaultPasswordKey, "vault-password")
	send := func(method, path string, data row) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, strings.NewReader(string(body)))
		r.Header.Set("X-Requested-With", "DNSGuard")
		r.AddCookie(&http.Cookie{Name: "dns_guard_session", Value: "test-session"})
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, r)
		return w
	}
	post := func(path string, data row) *httptest.ResponseRecorder {
		t.Helper()
		return send(http.MethodPost, path, data)
	}
	key := post("/api/servers/host-key", row{"address": "HOST.example:2222"})
	if key.Code != http.StatusOK || !strings.Contains(key.Body.String(), managedServerFingerprint(managedServerTestHostKey)) {
		t.Fatalf("host key: %d %s", key.Code, key.Body)
	}
	const password = " one-time password ` $ "
	data := row{"address": "HOST.example:2222", "username": "ubuntu", "password": password, "host_key": managedServerTestHostKey}
	result := post("/api/servers", data)
	var server row
	if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &server) != nil || server["host"] != "host.example" || server["port"] != float64(2222) || server["username"] != "ubuntu" {
		t.Fatalf("registration: %d %s", result.Code, result.Body)
	}
	if strings.Contains(result.Body.String(), password) || server["host_key"] != nil || server["password"] != nil {
		t.Fatal("registration exposed credentials")
	}
	keys, err := os.ReadFile(filepath.Join(dir, "home/.ssh/authorized_keys"))
	if err != nil || string(keys) != "existing-key\n"+managedServerTestHostKey+"\n" {
		t.Fatalf("authorized_keys: %q, %v", keys, err)
	}
	if got := post("/api/servers", data); got.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d %s", got.Code, got.Body)
	}
	assertRoles := func(want ...string) {
		t.Helper()
		roles := request(http.MethodGet, "/api/servers/roles")
		var names []string
		if roles.Code != http.StatusOK || json.Unmarshal(roles.Body.Bytes(), &names) != nil || !slices.Equal(names, want) {
			t.Fatalf("roles: %d %s", roles.Code, roles.Body)
		}
	}
	assertRoles("setup")
	if err := os.MkdirAll(filepath.Join(repo, "roles", "new_role", "meta"), 0o700); err != nil {
		t.Fatal(err)
	}
	assertRoles("new_role", "setup")
	id := str(server["id"])
	storedHostKey := func() string {
		t.Helper()
		return str(app.s.one("SELECT host_key FROM managed_servers WHERE id=?", id)["host_key"])
	}
	const reinstalledHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
	write("server-host-key", reinstalledHostKey)
	resetHostKey := func(path, hostKey string) *httptest.ResponseRecorder {
		t.Helper()
		return send(http.MethodPut, path, row{"host_key": hostKey})
	}
	if got := resetHostKey("/api/servers/"+id+"/host-key", "ssh-ed25519 not-a-key"); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid host key reset: %d %s", got.Code, got.Body)
	}
	if got := resetHostKey("/api/servers/missing/host-key", reinstalledHostKey); got.Code != http.StatusNotFound {
		t.Fatalf("host key reset of an unknown server: %d %s", got.Code, got.Body)
	}
	if got := resetHostKey("/api/servers/"+id+"/host-key", managedServerTestHostKey); got.Code != http.StatusBadGateway ||
		storedHostKey() != managedServerTestHostKey {
		t.Fatalf("host key reset with a key the server does not present: %d %s", got.Code, got.Body)
	}
	app.s.exec("UPDATE managed_servers SET run_status='running' WHERE id=?", id)
	if got := resetHostKey("/api/servers/"+id+"/host-key", reinstalledHostKey); got.Code != http.StatusConflict ||
		storedHostKey() != managedServerTestHostKey {
		t.Fatalf("host key reset during a run: %d %s", got.Code, got.Body)
	}
	app.s.exec("UPDATE managed_servers SET run_status=NULL WHERE id=?", id)
	if got := resetHostKey("/api/servers/"+id+"/host-key", reinstalledHostKey); got.Code != http.StatusOK ||
		!strings.Contains(got.Body.String(), `"id":"`+id+`"`) || strings.Contains(got.Body.String(), "host_key") ||
		storedHostKey() != reinstalledHostKey {
		t.Fatalf("host key reset: %d %s", got.Code, got.Body)
	}
	if got := post("/api/servers/"+id+"/ansible", row{"role": "../setup"}); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid role: %d %s", got.Code, got.Body)
	}
	for _, invalidVars := range []string{"ansible_host: other.example", `domain: "{{ example_value }}"`, "stack_files_src: ../../outside", "- not_a_mapping"} {
		if got := post("/api/servers/"+id+"/ansible", row{"role": "new_role", "variables": invalidVars}); got.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid role variables: %d %s", got.Code, got.Body)
		}
	}
	const yamlVars = "role_default: override\nstack_files_src: files/nodes\nsetup:\n  enabled: true\n  ports: [22, 2222]\n"
	if got := post("/api/servers/"+id+"/ansible", row{"role": "new_role", "variables": yamlVars}); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"run_status":"running"`) {
		t.Fatalf("start role: %d %s", got.Code, got.Body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := request(http.MethodGet, "/api/servers")
		if strings.Contains(got.Body.String(), `"run_status":"complete"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("rollup: %d %s", got.Code, got.Body)
		}
		time.Sleep(10 * time.Millisecond)
	}
	vars, err := os.ReadFile(filepath.Join(dir, "run-vars.json"))
	if err != nil || strings.Contains(string(vars), password) || !strings.Contains(string(vars), `"ansible_become":true`) ||
		!strings.Contains(string(vars), `"ansible_user":"ubuntu"`) || !strings.Contains(string(vars), "PreferredAuthentications=publickey") ||
		!strings.Contains(string(vars), `"setup":{"enabled":true,"ports":[22,2222]}`) || !strings.Contains(string(vars), `"role_default":"override"`) ||
		!strings.Contains(string(vars), filepath.Join(repo, "files", "nodes")) || strings.Contains(string(vars), "ssl_bootstrap_strategy") {
		t.Fatalf("unexpected Ansible variables: %s, %v", vars, err)
	}
	shared, err := os.ReadFile(filepath.Join(dir, "run-group-vars.yml"))
	if err != nil || string(shared) != "role_default: common\n" {
		t.Fatalf("the role workspace did not contain common variables: %s, %v", shared, err)
	}

	// An extra public key from the Ansible settings is installed on request, once.
	register := func(username string, extra bool) *httptest.ResponseRecorder {
		t.Helper()
		return post("/api/servers", row{"address": "host.example:2222", "username": username, "password": password,
			"host_key": reinstalledHostKey, "install_extra_key": extra})
	}
	if got := register("deploy", true); got.Code != http.StatusConflict {
		t.Fatalf("extra key without settings: %d %s", got.Code, got.Body)
	}
	const laptopKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"
	for _, invalidKey := range []string{"ssh-ed25519 not-a-key", laptopKey + "\n" + laptopKey, laptopKey + " bad\x01comment"} {
		if got := send(http.MethodPut, "/api/settings/ansible", row{"extra_ssh_public_key": invalidKey}); got.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid extra key %q: %d %s", invalidKey, got.Code, got.Body)
		}
	}
	if got := send(http.MethodPut, "/api/settings/ansible", row{"extra_ssh_public_key": " " + laptopKey + " me@laptop \n"}); got.Code != http.StatusOK {
		t.Fatalf("save extra key: %d %s", got.Code, got.Body)
	}
	if got := request(http.MethodGet, "/api/settings/ansible"); !strings.Contains(got.Body.String(), `"key":"`+laptopKey+` me@laptop"`) ||
		!strings.Contains(got.Body.String(), managedServerFingerprint(laptopKey)) {
		t.Fatalf("settings: %s", got.Body)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "home/.ssh/authorized_keys"))
	if got := register("deploy", false); got.Code != http.StatusOK {
		t.Fatalf("registration without the extra key: %d %s", got.Code, got.Body)
	}
	if keys, _ := os.ReadFile(filepath.Join(dir, "home/.ssh/authorized_keys")); string(keys) != string(before) {
		t.Fatalf("authorized_keys changed without the extra key: %q", keys)
	}
	for _, username := range []string{"admin", "operator"} {
		if got := register(username, true); got.Code != http.StatusOK {
			t.Fatalf("registration with the extra key: %d %s", got.Code, got.Body)
		}
	}
	if keys, _ := os.ReadFile(filepath.Join(dir, "home/.ssh/authorized_keys")); string(keys) != string(before)+laptopKey+" me@laptop\n" {
		t.Fatalf("authorized_keys with the extra key: %q", keys)
	}
	if got := send(http.MethodPut, "/api/settings/ansible", row{"extra_ssh_public_key": ""}); got.Code != http.StatusOK ||
		app.s.get(extraSSHPublicKey) != "" {
		t.Fatalf("remove extra key: %d %s", got.Code, got.Body)
	}
	if got := request(http.MethodGet, "/api/settings/ansible"); !strings.Contains(got.Body.String(), `"extra_ssh_public_key":null`) {
		t.Fatalf("settings after removal: %s", got.Body)
	}
}

func TestServerManagementUpgradeRetiresLegacyJobs(t *testing.T) {
	config := testConfig(filepath.Join(t.TempDir(), "guard.db"))
	app, err := New(config, Options{})
	if err != nil {
		t.Fatal(err)
	}
	app.s.exec(`CREATE TABLE server_orders (id TEXT PRIMARY KEY);
 INSERT INTO server_orders VALUES ('previous-order');
 CREATE TRIGGER replacement_reset_pool AFTER INSERT ON pools BEGIN SELECT RAISE(ABORT,'legacy trigger ran'); END;
 INSERT INTO notification_outbox(target_name,ip,pool_name,hostname,status,created_at)
 VALUES ('server','192.0.2.1','pool','pool.example','replacement_started','2026-11-30T00:00:00Z');`)
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err = New(config, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	app.s.exec("INSERT INTO pools (id,hostname) VALUES ('pool','pool.example')")
	if app.s.one("SELECT id FROM server_orders WHERE id='previous-order'") == nil {
		t.Fatal("historical records were erased by the upgrade")
	}
	if app.s.one("SELECT id FROM notification_outbox") != nil {
		t.Fatal("an obsolete hosting notification was kept in the delivery queue")
	}
	for _, path := range []string{"/api/server-orders", "/api/replacements", "/api/settings/providers"} {
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("retired endpoint %s returned %d", path, w.Code)
		}
	}
}
