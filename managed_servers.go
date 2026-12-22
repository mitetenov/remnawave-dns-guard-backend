package guard

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const managedServerHostAlias = "dns-guard-server"

// managedServerAgentID turns a managed server address into a DNS Guard agent ID: the colons
// of an IPv6 address become dashes, because an agent ID allows only letters, digits, "_", "." and "-".
func managedServerAgentID(host string) string {
	id := strings.ReplaceAll(host, ":", "-")
	if len(id) > 100 {
		id = id[:100]
	}
	return id
}

type managedServerAddress struct {
	host string
	port int
}

func parseManagedServerAddress(value string) (managedServerAddress, bool) {
	const defaultPort = 22
	value = strings.TrimSpace(value)
	host, port := value, defaultPort
	switch {
	case strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]"):
		host = value[1 : len(value)-1]
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return managedServerAddress{}, false
		}
	case strings.Contains(value, ":"):
		if _, err := netip.ParseAddr(value); err != nil {
			var portText string
			host, portText, err = net.SplitHostPort(value)
			if err != nil || strings.HasPrefix(portText, "+") {
				return managedServerAddress{}, false
			}
			port, err = strconv.Atoi(portText)
			if err != nil || port < 1 || port > 65535 {
				return managedServerAddress{}, false
			}
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return managedServerAddress{ip.Unmap().String(), port}, true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) == 0 || len(host) > 253 {
		return managedServerAddress{}, false
	}
	for _, label := range strings.Split(host, ".") {
		if !managedHostLabel.MatchString(label) {
			return managedServerAddress{}, false
		}
	}
	return managedServerAddress{host, port}, true
}

func (s *Store) initializeManagedServers() {
	s.exec(`CREATE TABLE IF NOT EXISTS managed_servers (
 id TEXT PRIMARY KEY, host TEXT NOT NULL, port INTEGER NOT NULL, username TEXT NOT NULL,
 host_key TEXT NOT NULL, created_at TEXT NOT NULL,
 role TEXT, run_status TEXT, run_error TEXT, run_started_at TEXT, run_finished_at TEXT,
 UNIQUE(host, port, username));`)
	existing := map[string]bool{}
	for _, column := range s.all("PRAGMA table_info(managed_servers)") {
		existing[str(column["name"])] = true
	}
	for _, name := range []string{"playbook", "inventory_group", "template_name", "run_log"} {
		if !existing[name] {
			s.exec("ALTER TABLE managed_servers ADD COLUMN " + name + " TEXT")
		}
	}
	s.initializeAnsibleTemplates()
	s.initializeSSHPublicKeys()
	s.exec("DELETE FROM settings WHERE key=?", retiredAnsibleVaultVariablesKey)
	s.exec(`UPDATE managed_servers SET run_status='failed',run_error='Работа backend прервалась',run_finished_at=? WHERE run_status='running'`, iso(time.Now()))
}

const managedServerPublicColumns = "id,host,port,username,created_at,role,playbook,inventory_group,template_name,run_status,run_error,run_started_at,run_finished_at"

func (a *App) managedServerRoutes() {
	a.route("GET /api/servers", "ui", func(w http.ResponseWriter, r *http.Request) any {
		return a.withStore(func() any {
			return a.s.all("SELECT " + managedServerPublicColumns + " FROM managed_servers ORDER BY created_at DESC,id")
		})
	})
	a.route("GET /api/servers/roles", "ui", func(w http.ResponseWriter, r *http.Request) any {
		w.Header().Set("Cache-Control", "no-store")
		roles, err := managedServerRoles(newManagedServerAnsible(a.s).repoDir)
		if err != nil {
			fail(http.StatusServiceUnavailable, err.Error())
		}
		return roles
	})
	a.managedServerLogRoute()
	a.managedServerAvailabilityRoute()
	a.route("GET /api/servers/playbooks", "ui", func(w http.ResponseWriter, r *http.Request) any {
		w.Header().Set("Cache-Control", "no-store")
		playbooks, err := managedServerPlaybooks(newManagedServerAnsible(a.s).repoDir)
		if err != nil {
			fail(http.StatusServiceUnavailable, err.Error())
		}
		return playbooks
	})
	a.route("POST /api/servers/{id}/ansible", "ui", func(w http.ResponseWriter, r *http.Request) any {
		var data managedServerRunRequest
		bodyObject(w, r, &data, nil)
		return a.serverRuns.start(r.PathValue("id"), data)
	})
	a.route("POST /api/servers/host-key", "ui", func(w http.ResponseWriter, r *http.Request) any {
		var data struct {
			Address string `json:"address"`
		}
		bodyObject(w, r, &data, []string{"address"})
		address, valid := parseManagedServerAddress(data.Address)
		if !valid {
			invalid("address")
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		key, err := scanManagedServerHostKey(ctx, address)
		if err != nil && a.withStore(func() any {
			return a.s.one("SELECT id FROM managed_servers WHERE host=? AND port=?", address.host, address.port) != nil
		}).(bool) {
			// The host key reset of a server whose sshd has moved since it was stored.
			for _, port := range managedServerOtherPorts(address.port) {
				if other, otherErr := scanManagedServerHostKey(ctx, managedServerAddress{address.host, port}); otherErr == nil {
					key, err = other, nil
					break
				}
			}
		}
		if err != nil {
			fail(http.StatusBadGateway, err.Error())
		}
		return row{"key": key, "fingerprint": managedServerFingerprint(key)}
	})
	a.route("PUT /api/servers/{id}/host-key", "ui", func(w http.ResponseWriter, r *http.Request) any {
		var data struct {
			HostKey string `json:"host_key"`
		}
		bodyObject(w, r, &data, []string{"host_key"})
		hostKey, valid := cleanSSHPublicKey(data.HostKey)
		if !valid {
			invalid("host_key")
		}
		id := r.PathValue("id")
		lock := "host-key:" + id
		if _, running := a.serverRegistrations.LoadOrStore(lock, true); running {
			fail(http.StatusConflict, "Ключ хоста этого сервера уже обновляется")
		}
		defer a.serverRegistrations.Delete(lock)
		var server row
		a.withStore(func() any {
			server = a.s.one("SELECT host,port,username,run_status FROM managed_servers WHERE id=?", id)
			if server == nil {
				fail(http.StatusNotFound, "сервер не найден")
			}
			if str(server["run_status"]) == "running" {
				fail(http.StatusConflict, "на этом сервере уже выполняется Ansible")
			}
			return nil
		})
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		address := managedServerAddress{str(server["host"]), int(num(server["port"]))}
		port, err := verifyManagedServerHostKey(ctx, a.s, address, str(server["username"]), hostKey)
		if err != nil {
			fail(http.StatusBadGateway, err.Error())
		}
		return a.withStore(func() any {
			if a.s.one("SELECT id FROM managed_servers WHERE host=? AND port=? AND username=? AND id<>?", address.host, port, server["username"], id) != nil {
				fail(http.StatusConflict, "Сервер с этим адресом и логином уже добавлен")
			}
			// A run that started during the check keeps the key it was started with.
			if changed, _ := a.s.exec(`UPDATE managed_servers SET host_key=?,port=? WHERE id=? AND (run_status IS NULL OR run_status<>'running')`, hostKey, port, id).RowsAffected(); changed == 0 {
				fail(http.StatusConflict, "на этом сервере уже выполняется Ansible")
			}
			return a.s.one("SELECT "+managedServerPublicColumns+" FROM managed_servers WHERE id=?", id)
		})
	})
	// Deleting a server also drops its pinned SSH host key: the known_hosts files of SSH and
	// Ansible are written from this row into the temporary workspace of each connection.
	a.route("DELETE /api/servers/{id}", "ui", func(w http.ResponseWriter, r *http.Request) any {
		id := r.PathValue("id")
		lock := "host-key:" + id
		if _, running := a.serverRegistrations.LoadOrStore(lock, true); running {
			fail(http.StatusConflict, "Ключ хоста этого сервера сейчас обновляется")
		}
		defer a.serverRegistrations.Delete(lock)
		return a.withStore(func() any {
			deleted, _ := a.s.exec(`DELETE FROM managed_servers WHERE id=? AND (run_status IS NULL OR run_status<>'running')`, id).RowsAffected()
			if deleted == 0 {
				if a.s.one("SELECT id FROM managed_servers WHERE id=?", id) == nil {
					fail(http.StatusNotFound, "сервер не найден")
				}
				fail(http.StatusConflict, "на этом сервере выполняется Ansible")
			}
			return row{"ok": true}
		})
	})
	a.route("POST /api/servers", "ui", func(w http.ResponseWriter, r *http.Request) any {
		data := struct {
			Address  string `json:"address"`
			Username string `json:"username"`
			Password string `json:"password"`
			HostKey  string `json:"host_key"`
			// SSHKeyIDs selects saved public keys to install next to the DNS Guard login key.
			SSHKeyIDs []string `json:"ssh_key_ids"`
		}{Username: "root"}
		bodyObject(w, r, &data, []string{"address", "password", "host_key"})
		address, valid := parseManagedServerAddress(data.Address)
		if !valid {
			invalid("address")
		}
		username := strings.TrimSpace(data.Username)
		if !managedSSHUser.MatchString(username) {
			invalid("username")
		}
		if len(data.Password) == 0 || len(data.Password) > 1000 || strings.ContainsAny(data.Password, "\x00\r\n") {
			invalid("password")
		}
		hostKey, valid := cleanSSHPublicKey(data.HostKey)
		if !valid {
			invalid("host_key")
		}
		registration := net.JoinHostPort(address.host, strconv.Itoa(address.port)) + "@" + username
		if _, running := a.serverRegistrations.LoadOrStore(registration, true); running {
			fail(http.StatusConflict, "Подключение к этому серверу уже выполняется")
		}
		defer a.serverRegistrations.Delete(registration)
		lookup := "SELECT " + managedServerPublicColumns + " FROM managed_servers WHERE host=? AND port=? AND username=?"
		var extraKeys []string
		a.withStore(func() any {
			if a.s.one(lookup, address.host, address.port, username) != nil {
				fail(http.StatusConflict, "Сервер с этим адресом и логином уже добавлен")
			}
			extraKeys = a.s.selectedSSHPublicKeys(data.SSHKeyIDs)
			return nil
		})
		ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		if err := registerManagedServerSSH(ctx, a.s, address, username, data.Password, hostKey, extraKeys...); err != nil {
			fail(http.StatusBadGateway, err.Error())
		}
		return a.withStore(func() any {
			a.s.exec(`INSERT INTO managed_servers (id,host,port,username,host_key,created_at) VALUES (?,?,?,?,?,?)
 ON CONFLICT(host,port,username) DO NOTHING`, uid(), address.host, address.port, username, hostKey, iso(time.Now()))
			return a.s.one(lookup, address.host, address.port, username)
		})
	})
}
