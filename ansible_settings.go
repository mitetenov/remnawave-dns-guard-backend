package guard

import (
	"net/http"
	"os"
	"strings"
)

func (a *App) ansibleSettingsRoutes() {
	a.route("GET /api/settings/ansible", "ui", func(w http.ResponseWriter, r *http.Request) any {
		return a.withStore(func() any {
			return row{
				"ansible_vault_password_configured": a.s.get(ansibleVaultPasswordKey) != "" || os.Getenv("ANSIBLE_VAULT_PASSWORD_FILE") != "",
				"ansible_vault_file_configured":     a.s.get(ansibleVaultVariablesKey) != "",
				"ansible_ssh_key_configured":        a.s.get(ansibleSSHKey) != "" || os.Getenv("ANSIBLE_SSH_KEY") != "",
			}
		})
	})
	a.route("PUT /api/settings/ansible", "ui", a.saveAnsibleSettings)
}

func (a *App) saveAnsibleSettings(w http.ResponseWriter, r *http.Request) any {
	var data struct {
		Password *string `json:"vault_password"`
		File     *string `json:"vault_file"`
		SSHKey   *string `json:"ssh_private_key"`
	}
	bodyObject(w, r, &data, nil)
	if data.Password == nil && data.File == nil && data.SSHKey == nil {
		invalid("request")
	}
	if data.Password != nil && (!textLength(*data.Password, 1, 4096) || strings.TrimSpace(*data.Password) == "" ||
		strings.ContainsAny(*data.Password, "\r\n\x00")) {
		invalid("vault_password")
	}
	var file string
	if data.File != nil {
		file = strings.ReplaceAll(strings.TrimSpace(*data.File), "\r\n", "\n") + "\n"
		if !validAnsibleVaultFile(file) {
			invalid("vault_file")
		}
	}
	var sshKey string
	if data.SSHKey != nil {
		sshKey = strings.ReplaceAll(strings.TrimSpace(*data.SSHKey), "\r\n", "\n") + "\n"
		if !validAnsibleSSHIdentity(r.Context(), sshKey) {
			invalid("ssh_private_key")
		}
	}
	return a.withStore(func() any {
		if existing := a.s.get(ansibleSSHKey); sshKey != "" && existing != "" && existing != sshKey {
			fail(409, "Ключ Ansible уже используется. Подключённые серверы используют этот ключ")
		}
		a.s.transaction(func() {
			if data.Password != nil {
				a.s.set(ansibleVaultPasswordKey, *data.Password)
			}
			if data.File != nil {
				a.s.set(ansibleVaultVariablesKey, file)
			}
			if sshKey != "" {
				a.s.set(ansibleSSHKey, sshKey)
			}
		})
		return row{"ok": true}
	})
}
