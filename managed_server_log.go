package guard

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

const (
	managedRunLogLimit   = 256 << 10
	managedRunLogTrimmed = "[начало журнала не показано: хранятся последние 256 КиБ]\n"
)

// managedRunLogInterval is how often a running playbook's output is stored for the panel.
var managedRunLogInterval = 2 * time.Second

// managedRunLog follows the ansible-playbook output file of one run. Ansible writes straight
// to the file, so SSH master connections that outlive the playbook never hold a pipe open.
type managedRunLog struct {
	mu      sync.Mutex
	path    string
	content string
	notes   string
}

func (l *managedRunLog) attach(path string) {
	l.mu.Lock()
	l.path = path
	l.mu.Unlock()
}

// detach reads the final output before the workspace with the file is removed.
func (l *managedRunLog) detach() {
	l.refresh()
	l.mu.Lock()
	l.path = ""
	l.mu.Unlock()
}

func (l *managedRunLog) note(line string) {
	l.mu.Lock()
	l.notes += line + "\n"
	l.mu.Unlock()
}

func (l *managedRunLog) refresh() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return
	}
	if content, ok := readLogTail(l.path, managedRunLogLimit); ok {
		l.content = content
	}
}

func (l *managedRunLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.content != "" && l.notes != "" && l.content[len(l.content)-1] != '\n' {
		return l.content + "\n" + l.notes
	}
	return l.content + l.notes
}

func readLogTail(path string, limit int64) (string, bool) {
	file, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", false
	}
	trimmed := info.Size() > limit
	if trimmed {
		if _, err := file.Seek(info.Size()-limit, io.SeekStart); err != nil {
			return "", false
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return "", false
	}
	if trimmed {
		// Start at a whole line, which also keeps multi-byte characters intact.
		if index := bytes.IndexByte(data, '\n'); index >= 0 {
			data = data[index+1:]
		}
		return managedRunLogTrimmed + string(bytes.ToValidUTF8(data, []byte("�"))), true
	}
	return string(bytes.ToValidUTF8(data, []byte("�"))), true
}

// follow stores the run output every few seconds until stop is closed.
func (m *managedServerRuns) follow(id string, log *managedRunLog, stop <-chan struct{}) {
	ticker := time.NewTicker(managedRunLogInterval)
	defer ticker.Stop()
	saved := ""
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			log.refresh()
			if text := log.text(); text != saved {
				saved = text
				m.a.withStore(func() any {
					m.a.s.exec("UPDATE managed_servers SET run_log=? WHERE id=? AND run_status='running'", m.a.s.cipher.encrypt([]byte(text)), id)
					return nil
				})
			}
		}
	}
}

func (a *App) managedServerLogRoute() {
	a.route("GET /api/servers/{id}/log", "ui", func(w http.ResponseWriter, r *http.Request) any {
		// The output can include values of host variables, so it is never cached.
		w.Header().Set("Cache-Control", "no-store")
		return a.withStore(func() any {
			server := a.s.one("SELECT run_status,run_log FROM managed_servers WHERE id=?", r.PathValue("id"))
			if server == nil {
				fail(http.StatusNotFound, "сервер не найден")
			}
			log := ""
			if encrypted := str(server["run_log"]); encrypted != "" {
				plain, err := a.s.cipher.decrypt(encrypted)
				if err != nil {
					panic(err)
				}
				log = string(plain)
			}
			return row{"run_status": server["run_status"], "log": log}
		})
	})
}
