package guard

import (
	"context"
	"net/http"
	"os"
	"time"
)

// managedServerAvailabilityRoute reports whether DNS Guard can run something on a server now.
// It makes the same pinned public-key login Ansible uses, so an open port alone is not enough.
func (a *App) managedServerAvailabilityRoute() {
	a.route("GET /api/servers/{id}/ssh", "ui", func(w http.ResponseWriter, r *http.Request) any {
		w.Header().Set("Cache-Control", "no-store")
		if !ansibleSupported {
			fail(http.StatusServiceUnavailable, "подключение по SSH недоступно на этой платформе")
		}
		var server row
		a.withStore(func() any {
			server = a.s.one("SELECT host,port,username,host_key FROM managed_servers WHERE id=?", r.PathValue("id"))
			if server == nil {
				fail(http.StatusNotFound, "сервер не найден")
			}
			return nil
		})
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		work, err := newManagedServerAnsible(a.s).createAnsibleWorkspace(ctx, managedServerHostAlias+" "+str(server["host_key"])+"\n")
		if err != nil {
			// A problem on the DNS Guard side says nothing about the server.
			fail(http.StatusServiceUnavailable, "не удалось подготовить SSH-ключ Ansible")
		}
		defer os.RemoveAll(work)
		address := managedServerAddress{str(server["host"]), int(num(server["port"]))}
		result := row{"available": true, "error": nil}
		if err := managedServerKeyLogin(ctx, work, address, str(server["username"])); err != nil {
			result = row{"available": false, "error": err.Error()}
		}
		result["checked_at"] = iso(time.Now())
		return result
	})
}
