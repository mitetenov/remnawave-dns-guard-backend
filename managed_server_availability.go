package guard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// managedServerSSHPort is the port the Ansible repository moves sshd to.
const managedServerSSHPort = 22222

// managedServerOtherPorts lists where sshd may be when it left the stored port: a playbook
// moved it to the managed port, or a reinstall brought it back to the default one.
func managedServerOtherPorts(port int) []int {
	var others []int
	for _, candidate := range []int{managedServerSSHPort, 22} {
		if candidate != port {
			others = append(others, candidate)
		}
	}
	return others
}

// locateManagedServerSSH logs in on the stored port, then on the other usual ones, and returns
// the port that accepted the login. The pinned host key proves it is the same server. When no
// port works, the error describes the stored one.
func locateManagedServerSSH(ctx context.Context, work string, address managedServerAddress, username string) (int, error) {
	err := managedServerKeyLogin(ctx, work, address, username)
	if err == nil {
		return address.port, nil
	}
	for _, port := range managedServerOtherPorts(address.port) {
		if managedServerKeyLogin(ctx, work, managedServerAddress{address.host, port}, username) == nil {
			return port, nil
		}
	}
	return address.port, err
}

type managedServerSSHState struct {
	port int
	// err says why the server cannot be used; nil when it accepts the login.
	err error
}

// checkManagedServerSSH finds the port where the server accepts the DNS Guard login and stores
// it when it changed, so later runs, checks and host key resets use it. The returned error
// means the check itself failed. A missing server gives a nil state.
func (a *App) checkManagedServerSSH(ctx context.Context, id string) (*managedServerSSHState, error) {
	var server row
	a.withStore(func() any {
		server = a.s.one("SELECT host,port,username,host_key FROM managed_servers WHERE id=?", id)
		return nil
	})
	if server == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	work, err := newManagedServerAnsible(a.s).createAnsibleWorkspace(ctx, managedServerHostAlias+" "+str(server["host_key"])+"\n")
	if err != nil {
		return nil, errors.New("не удалось подготовить SSH-ключ Ansible")
	}
	defer os.RemoveAll(work)
	address := managedServerAddress{str(server["host"]), int(num(server["port"]))}
	port, err := locateManagedServerSSH(ctx, work, address, str(server["username"]))
	if err != nil || port == address.port {
		return &managedServerSSHState{address.port, err}, nil
	}
	state := &managedServerSSHState{port: port}
	a.withStore(func() any {
		if a.s.one("SELECT id FROM managed_servers WHERE host=? AND port=? AND username=? AND id<>?", address.host, port, server["username"], id) != nil {
			state = &managedServerSSHState{address.port, fmt.Errorf("SSH переехал на порт %d, и сервер с этим портом уже добавлен отдельно", port)}
			return nil
		}
		// A host key reset that finished during the check has already stored its own port.
		a.s.exec("UPDATE managed_servers SET port=? WHERE id=? AND port=? AND host_key=?", port, id, address.port, server["host_key"])
		return nil
	})
	return state, nil
}

// managedServerAvailabilityRoute reports whether DNS Guard can run something on a server now.
// It makes the same pinned public-key login Ansible uses, so an open port alone is not enough.
func (a *App) managedServerAvailabilityRoute() {
	a.route("GET /api/servers/{id}/ssh", "ui", func(w http.ResponseWriter, r *http.Request) any {
		w.Header().Set("Cache-Control", "no-store")
		if !ansibleSupported {
			fail(http.StatusServiceUnavailable, "подключение по SSH недоступно на этой платформе")
		}
		state, err := a.checkManagedServerSSH(r.Context(), r.PathValue("id"))
		if err != nil {
			// A problem on the DNS Guard side says nothing about the server.
			fail(http.StatusServiceUnavailable, err.Error())
		}
		if state == nil {
			fail(http.StatusNotFound, "сервер не найден")
		}
		result := row{"available": state.err == nil, "error": nil, "port": state.port, "checked_at": iso(time.Now())}
		if state.err != nil {
			result["error"] = state.err.Error()
		}
		return result
	})
}
