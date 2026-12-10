package guard

import (
	"net/http"
	"strings"
	"time"
)

const ansibleTemplateLimit = 200

func (s *Store) initializeAnsibleTemplates() {
	s.exec(`CREATE TABLE IF NOT EXISTS ansible_templates (
 id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE, variables TEXT NOT NULL,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);`)
}

// ansibleTemplate returns a stored template with decrypted variables. The caller holds the store lock.
func (s *Store) ansibleTemplate(id string) row {
	template := s.one("SELECT id,name,variables,created_at,updated_at FROM ansible_templates WHERE id=?", id)
	if template == nil {
		return nil
	}
	plain, err := s.cipher.decrypt(str(template["variables"]))
	if err != nil {
		panic(err)
	}
	template["variables"] = string(plain)
	return template
}

type ansibleTemplateInput struct {
	Name      string `json:"name"`
	Variables string `json:"variables"`
}

func (a *App) validAnsibleTemplate(w http.ResponseWriter, r *http.Request) ansibleTemplateInput {
	var data ansibleTemplateInput
	bodyObject(w, r, &data, []string{"name", "variables"})
	data.Name = strings.TrimSpace(data.Name)
	if !textLength(data.Name, 1, 100) || strings.ContainsFunc(data.Name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		invalid("name")
	}
	data.Variables = strings.ReplaceAll(data.Variables, "\r\n", "\n")
	vars, err := parseManagedAnsibleVars(newManagedServerAnsible(a.s).repoDir, data.Variables)
	if err != nil {
		fail(http.StatusUnprocessableEntity, err.Error())
	}
	if len(vars) == 0 {
		fail(http.StatusUnprocessableEntity, "добавьте в шаблон хотя бы одну переменную")
	}
	return data
}

func (a *App) ansibleTemplateRoutes() {
	a.route("GET /api/ansible/templates", "ui", func(w http.ResponseWriter, r *http.Request) any {
		// Templates may hold node secrets, so responses are never cached.
		w.Header().Set("Cache-Control", "no-store")
		return a.withStore(func() any {
			templates := []row{}
			for _, item := range a.s.all("SELECT id FROM ansible_templates ORDER BY name COLLATE NOCASE,id") {
				templates = append(templates, a.s.ansibleTemplate(str(item["id"])))
			}
			return templates
		})
	})
	a.route("POST /api/ansible/templates", "ui", func(w http.ResponseWriter, r *http.Request) any {
		data := a.validAnsibleTemplate(w, r)
		w.Header().Set("Cache-Control", "no-store")
		return a.withStore(func() any {
			if a.s.one("SELECT id FROM ansible_templates WHERE name=?", data.Name) != nil {
				fail(http.StatusConflict, "Шаблон с таким названием уже есть")
			}
			if count := a.s.one("SELECT COUNT(*) AS n FROM ansible_templates"); num(count["n"]) >= ansibleTemplateLimit {
				fail(http.StatusConflict, "Достигнут предел в 200 шаблонов")
			}
			id, now := uid(), iso(time.Now())
			a.s.exec("INSERT INTO ansible_templates (id,name,variables,created_at,updated_at) VALUES (?,?,?,?,?)",
				id, data.Name, a.s.cipher.encrypt([]byte(data.Variables)), now, now)
			return a.s.ansibleTemplate(id)
		})
	})
	a.route("PUT /api/ansible/templates/{id}", "ui", func(w http.ResponseWriter, r *http.Request) any {
		data := a.validAnsibleTemplate(w, r)
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		return a.withStore(func() any {
			if a.s.one("SELECT id FROM ansible_templates WHERE id=?", id) == nil {
				fail(http.StatusNotFound, "шаблон не найден")
			}
			if a.s.one("SELECT id FROM ansible_templates WHERE name=? AND id<>?", data.Name, id) != nil {
				fail(http.StatusConflict, "Шаблон с таким названием уже есть")
			}
			a.s.exec("UPDATE ansible_templates SET name=?,variables=?,updated_at=? WHERE id=?",
				data.Name, a.s.cipher.encrypt([]byte(data.Variables)), iso(time.Now()), id)
			return a.s.ansibleTemplate(id)
		})
	})
	a.route("DELETE /api/ansible/templates/{id}", "ui", func(w http.ResponseWriter, r *http.Request) any {
		return a.withStore(func() any {
			if n, err := a.s.exec("DELETE FROM ansible_templates WHERE id=?", r.PathValue("id")).RowsAffected(); err != nil || n == 0 {
				fail(http.StatusNotFound, "шаблон не найден")
			}
			return row{"ok": true}
		})
	})
}
