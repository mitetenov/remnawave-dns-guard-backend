package guard

import (
	"net/http"
	"strings"
	"time"
)

// sshPublicKeyLimit caps the saved public keys that server registration can install.
const sshPublicKeyLimit = 100

// legacyExtraSSHPublicKey held the single extra key of earlier versions.
const legacyExtraSSHPublicKey = "extra_ssh_public_key"

// initializeSSHPublicKeys creates the table of named public keys, such as a laptop key,
// that server registration can install next to the DNS Guard login key.
func (s *Store) initializeSSHPublicKeys() {
	s.exec(`CREATE TABLE IF NOT EXISTS ssh_public_keys (
 id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE, key TEXT NOT NULL,
 fingerprint TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL);`)
	if key := s.get(legacyExtraSSHPublicKey); key != "" {
		s.transaction(func() {
			name := strings.Join(strings.Fields(key)[2:], " ")
			if !validSSHKeyName(name) {
				name = "Мой ключ"
			}
			s.exec(`INSERT INTO ssh_public_keys (id,name,key,fingerprint,created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING`,
				uid(), name, key, managedServerFingerprint(key), iso(time.Now()))
			s.exec("DELETE FROM settings WHERE key=?", legacyExtraSSHPublicKey)
		})
	}
}

func validSSHKeyName(name string) bool {
	return textLength(name, 1, 100) && strings.TrimSpace(name) == name &&
		!strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// cleanNamedSSHPublicKey validates a single authorized_keys entry and keeps its comment.
func cleanNamedSSHPublicKey(value string) (string, bool) {
	value = strings.TrimSpace(value)
	key, valid := cleanSSHPublicKey(value)
	if !valid {
		return "", false
	}
	comment := strings.Join(strings.Fields(value)[2:], " ")
	if len(comment) > 256 || strings.ContainsFunc(comment, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", false
	}
	if comment != "" {
		key += " " + comment
	}
	return key, true
}

const sshPublicKeyColumns = "id,name,key,fingerprint,created_at"

func (a *App) sshPublicKeyRoutes() {
	a.route("GET /api/settings/ssh-keys", "ui", func(w http.ResponseWriter, r *http.Request) any {
		return a.withStore(func() any {
			return a.s.all("SELECT " + sshPublicKeyColumns + " FROM ssh_public_keys ORDER BY name COLLATE NOCASE,id")
		})
	})
	a.route("POST /api/settings/ssh-keys", "ui", func(w http.ResponseWriter, r *http.Request) any {
		var data struct {
			Name string `json:"name"`
			Key  string `json:"key"`
		}
		bodyObject(w, r, &data, []string{"name", "key"})
		name := strings.TrimSpace(data.Name)
		if !validSSHKeyName(name) {
			invalid("name")
		}
		key, valid := cleanNamedSSHPublicKey(data.Key)
		if !valid {
			invalid("key")
		}
		fingerprint := managedServerFingerprint(key)
		return a.withStore(func() any {
			if a.s.one("SELECT id FROM ssh_public_keys WHERE name=?", name) != nil {
				fail(http.StatusConflict, "SSH-ключ с таким названием уже есть")
			}
			if existing := a.s.one("SELECT name FROM ssh_public_keys WHERE fingerprint=?", fingerprint); existing != nil {
				fail(http.StatusConflict, "Этот SSH-ключ уже сохранён под названием «"+str(existing["name"])+"»")
			}
			if count := a.s.one("SELECT COUNT(*) AS n FROM ssh_public_keys"); num(count["n"]) >= sshPublicKeyLimit {
				fail(http.StatusConflict, "Достигнут предел в 100 SSH-ключей")
			}
			id := uid()
			a.s.exec("INSERT INTO ssh_public_keys (id,name,key,fingerprint,created_at) VALUES (?,?,?,?,?)",
				id, name, key, fingerprint, iso(time.Now()))
			return a.s.one("SELECT "+sshPublicKeyColumns+" FROM ssh_public_keys WHERE id=?", id)
		})
	})
	a.route("DELETE /api/settings/ssh-keys/{id}", "ui", func(w http.ResponseWriter, r *http.Request) any {
		return a.withStore(func() any {
			if n, err := a.s.exec("DELETE FROM ssh_public_keys WHERE id=?", r.PathValue("id")).RowsAffected(); err != nil || n == 0 {
				fail(http.StatusNotFound, "SSH-ключ не найден")
			}
			return row{"ok": true}
		})
	})
}

// selectedSSHPublicKeys returns the saved keys with the given ids. The caller holds the store lock.
func (s *Store) selectedSSHPublicKeys(ids []string) []string {
	if len(ids) > sshPublicKeyLimit {
		invalid("ssh_key_ids")
	}
	keys, seen := []string{}, map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		saved := s.one("SELECT key FROM ssh_public_keys WHERE id=?", id)
		if saved == nil {
			fail(http.StatusConflict, "Выбранный SSH-ключ удалён из настроек. Обновите список ключей")
		}
		keys = append(keys, str(saved["key"]))
	}
	return keys
}
