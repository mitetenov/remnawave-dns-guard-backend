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
	write("ssh-keyscan", `#!/bin/sh
if [ -f "${0%/*}/sshd-port" ]; then case " $* " in *" -p $(cat "${0%/*}/sshd-port") "*) ;; *) exit 1 ;; esac; fi
`+"printf '%s\\n' 'host.example "+managedServerTestHostKey+"'\n")
	write("ssh-keygen", "#!/bin/sh\nprintf '%s\\n' '"+managedServerTestHostKey+"'\n")
	write("ssh", `#!/bin/sh
set -eu
args=" $* "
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
if [ -f "${0%/*}/sshd-port" ]; then
 case "$args" in *" -p $(cat "${0%/*}/sshd-port") "*) ;; *) echo 'Connection refused' >&2; exit 255 ;; esac
fi
if [ "$mode" = yes ] && [ -f "${0%/*}/ssh-failure" ]; then cat "${0%/*}/ssh-failure" >&2; exit 255; fi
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
if [ -f "${0%/*}/next-sshd-port" ]; then mv "${0%/*}/next-sshd-port" "${0%/*}/sshd-port"; fi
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
	checkSSH := func(available bool, reason any) {
		t.Helper()
		got := request(http.MethodGet, "/api/servers/"+id+"/ssh")
		var result row
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &result) != nil || result["available"] != available ||
			result["error"] != reason || str(result["checked_at"]) == "" {
			t.Fatalf("SSH availability: %d %s", got.Code, got.Body)
		}
	}
	checkSSH(true, nil)
	for output, reason := range map[string]string{
		"Host key verification failed.":                          "ключ SSH-хоста не совпадает с закреплённым",
		"ubuntu@host.example: Permission denied (publickey).":    "сервер отклонил вход по SSH-ключу",
		"ssh: connect to host host.example port 2222: timed out": "нет соединения с сервером",
	} {
		write("ssh-failure", output+"\n")
		checkSSH(false, reason)
	}
	if err := os.Remove(filepath.Join(dir, "ssh-failure")); err != nil {
		t.Fatal(err)
	}
	checkSSH(true, nil)
	// sshd moves to the managed port: the check finds it there and stores the port.
	storedPort := func() int { return int(num(app.s.one("SELECT port FROM managed_servers WHERE id=?", id)["port"])) }
	write("sshd-port", "22222")
	app.s.exec("INSERT INTO managed_servers (id,host,port,username,host_key,created_at) VALUES ('twin','host.example',22222,'ubuntu','key','')")
	checkSSH(false, "SSH переехал на порт 22222, и сервер с этим портом уже добавлен отдельно")
	app.s.exec("DELETE FROM managed_servers WHERE id='twin'")
	if storedPort() != 2222 {
		t.Fatalf("port taken from another server: %d", storedPort())
	}
	checkSSH(true, nil)
	if storedPort() != 22222 {
		t.Fatalf("port after the move: %d", storedPort())
	}
	// A reinstalled server is back on port 22: the host key reset finds and stores it.
	write("sshd-port", "22")
	if got := post("/api/servers/host-key", row{"address": "host.example:22222"}); got.Code != http.StatusOK {
		t.Fatalf("host key scan of a moved server: %d %s", got.Code, got.Body)
	}
	if got := post("/api/servers/host-key", row{"address": "new.example:22222"}); got.Code != http.StatusBadGateway {
		t.Fatalf("host key scan of an unknown server used another port: %d %s", got.Code, got.Body)
	}
	if got := resetHostKey("/api/servers/"+id+"/host-key", reinstalledHostKey); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"port":22,`) {
		t.Fatalf("host key reset of a moved server: %d %s", got.Code, got.Body)
	}
	// The role run below moves sshd again.
	write("next-sshd-port", "22222")
	if got := request(http.MethodGet, "/api/servers/missing/ssh"); got.Code != http.StatusNotFound {
		t.Fatalf("SSH availability of an unknown server: %d %s", got.Code, got.Body)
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
	if storedPort() != 22222 {
		t.Fatalf("port after a run that moved sshd: %d", storedPort())
	}
	if err := os.Remove(filepath.Join(dir, "sshd-port")); err != nil {
		t.Fatal(err)
	}
	vars, err := os.ReadFile(filepath.Join(dir, "run-vars.json"))
	if err != nil || strings.Contains(string(vars), password) || !strings.Contains(string(vars), `"ansible_become":true`) ||
		!strings.Contains(string(vars), `"ansible_user":"ubuntu"`) || !strings.Contains(string(vars), "PreferredAuthentications=publickey") ||
		!strings.Contains(string(vars), `"setup":{"enabled":true,"ports":[22,2222]}`) || !strings.Contains(string(vars), `"role_default":"override"`) ||
		!strings.Contains(string(vars), `"dns_guard_agent_id":"host.example"`) ||
		!strings.Contains(string(vars), filepath.Join(repo, "files", "nodes")) || strings.Contains(string(vars), "ssl_bootstrap_strategy") {
		t.Fatalf("unexpected Ansible variables: %s, %v", vars, err)
	}
	shared, err := os.ReadFile(filepath.Join(dir, "run-group-vars.yml"))
	if err != nil || string(shared) != "role_default: common\n" {
		t.Fatalf("the role workspace did not contain common variables: %s, %v", shared, err)
	}

	// Saved named public keys are installed when selected, each only once.
	register := func(username string, ids ...string) *httptest.ResponseRecorder {
		t.Helper()
		data := row{"address": "host.example:2222", "username": username, "password": password, "host_key": reinstalledHostKey}
		if ids != nil {
			data["ssh_key_ids"] = ids
		}
		return post("/api/servers", data)
	}
	if got := register("deploy", "missing"); got.Code != http.StatusConflict {
		t.Fatalf("unknown SSH key: %d %s", got.Code, got.Body)
	}
	const macKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"
	const workKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD"
	for _, invalidKey := range []row{{"name": "mac", "key": "ssh-ed25519 not-a-key"}, {"name": "mac", "key": macKey + "\n" + macKey},
		{"name": "mac", "key": macKey + " bad\x01comment"}, {"name": " ", "key": macKey}, {"name": "bad\nname", "key": macKey}} {
		if got := post("/api/settings/ssh-keys", invalidKey); got.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid SSH key %v: %d %s", invalidKey, got.Code, got.Body)
		}
	}
	saveKey := func(name, key string) string {
		t.Helper()
		got := post("/api/settings/ssh-keys", row{"name": name, "key": key})
		var saved row
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &saved) != nil || saved["fingerprint"] != managedServerFingerprint(strings.TrimSpace(key)) {
			t.Fatalf("save SSH key %s: %d %s", name, got.Code, got.Body)
		}
		return str(saved["id"])
	}
	mac := saveKey(" mac ", " "+macKey+" me@laptop \n")
	work := saveKey("work", workKey)
	if got := post("/api/settings/ssh-keys", row{"name": "MAC", "key": workKey}); got.Code != http.StatusConflict {
		t.Fatalf("duplicate name: %d %s", got.Code, got.Body)
	}
	if got := post("/api/settings/ssh-keys", row{"name": "other", "key": macKey + " other comment"}); got.Code != http.StatusConflict {
		t.Fatalf("duplicate key: %d %s", got.Code, got.Body)
	}
	var listed []row
	if got := request(http.MethodGet, "/api/settings/ssh-keys"); json.Unmarshal(got.Body.Bytes(), &listed) != nil || len(listed) != 2 ||
		listed[0]["name"] != "mac" || listed[0]["key"] != macKey+" me@laptop" || listed[1]["name"] != "work" {
		t.Fatalf("SSH keys: %s", got.Body)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "home/.ssh/authorized_keys"))
	if got := register("deploy", []string{}...); got.Code != http.StatusOK {
		t.Fatalf("registration without saved keys: %d %s", got.Code, got.Body)
	}
	if keys, _ := os.ReadFile(filepath.Join(dir, "home/.ssh/authorized_keys")); string(keys) != string(before) {
		t.Fatalf("authorized_keys changed without selected keys: %q", keys)
	}
	if got := register("nobody"); got.Code != http.StatusOK {
		t.Fatalf("registration without the field: %d %s", got.Code, got.Body)
	}
	if got := register("admin", mac); got.Code != http.StatusOK {
		t.Fatalf("registration with one key: %d %s", got.Code, got.Body)
	}
	if got := register("operator", work, mac, work); got.Code != http.StatusOK {
		t.Fatalf("registration with two keys: %d %s", got.Code, got.Body)
	}
	if keys, _ := os.ReadFile(filepath.Join(dir, "home/.ssh/authorized_keys")); string(keys) != string(before)+macKey+" me@laptop\n"+workKey+"\n" {
		t.Fatalf("authorized_keys with selected keys: %q", keys)
	}
	if got := send(http.MethodDelete, "/api/settings/ssh-keys/"+mac, nil); got.Code != http.StatusOK {
		t.Fatalf("delete SSH key: %d %s", got.Code, got.Body)
	}
	if got := send(http.MethodDelete, "/api/settings/ssh-keys/"+mac, nil); got.Code != http.StatusNotFound {
		t.Fatalf("delete a missing SSH key: %d %s", got.Code, got.Body)
	}
	if got := register("removed", mac); got.Code != http.StatusConflict {
		t.Fatalf("registration with a deleted key: %d %s", got.Code, got.Body)
	}

	// Deleting a server removes its row with the pinned host key; a running server stays.
	app.s.exec("UPDATE managed_servers SET run_status='running' WHERE id=?", id)
	if got := send(http.MethodDelete, "/api/servers/"+id, nil); got.Code != http.StatusConflict || storedHostKey() != reinstalledHostKey {
		t.Fatalf("delete during a run: %d %s", got.Code, got.Body)
	}
	app.s.exec("UPDATE managed_servers SET run_status='complete' WHERE id=?", id)
	if got := send(http.MethodDelete, "/api/servers/"+id, nil); got.Code != http.StatusOK {
		t.Fatalf("delete server: %d %s", got.Code, got.Body)
	}
	if app.s.one("SELECT id FROM managed_servers WHERE id=?", id) != nil {
		t.Fatal("the deleted server row and its host key remained")
	}
	if got := request(http.MethodGet, "/api/servers"); strings.Contains(got.Body.String(), `"id":"`+id+`"`) {
		t.Fatalf("the deleted server is still listed: %s", got.Body)
	}
	if got := send(http.MethodDelete, "/api/servers/"+id, nil); got.Code != http.StatusNotFound {
		t.Fatalf("delete a missing server: %d %s", got.Code, got.Body)
	}
	if got := post("/api/servers/"+id+"/ansible", row{"role": "new_role"}); got.Code != http.StatusNotFound {
		t.Fatalf("run on a deleted server: %d %s", got.Code, got.Body)
	}
	// The same address and login can be added again with the key the server presents now.
	if got := register("ubuntu"); got.Code != http.StatusOK || strings.Contains(got.Body.String(), `"id":"`+id+`"`) {
		t.Fatalf("registration after delete: %d %s", got.Code, got.Body)
	}
}

func TestSingleExtraSSHKeyBecomesNamedKey(t *testing.T) {
	config := testConfig(filepath.Join(t.TempDir(), "guard.db"))
	app, err := New(config, Options{})
	if err != nil {
		t.Fatal(err)
	}
	app.s.set(legacyExtraSSHPublicKey, managedServerTestHostKey+" me@laptop")
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err = New(config, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	keys := app.s.all("SELECT name,key FROM ssh_public_keys")
	if len(keys) != 1 || keys[0]["name"] != "me@laptop" || keys[0]["key"] != managedServerTestHostKey+" me@laptop" ||
		app.s.get(legacyExtraSSHPublicKey) != "" {
		t.Fatalf("migrated keys: %v", keys)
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
