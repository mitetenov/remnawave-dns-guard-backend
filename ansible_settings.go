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
				"ansible_ssh_key_configured":        a.s.get(ansibleSSHKey) != "" || os.Getenv("ANSIBLE_SSH_KEY") != "",
				"extra_ssh_public_key":              extraSSHPublicKeyRow(a.s.get(extraSSHPublicKey)),
			}
		})
	})
	a.route("PUT /api/settings/ansible", "ui", a.saveAnsibleSettings)
}

func (a *App) saveAnsibleSettings(w http.ResponseWriter, r *http.Request) any {
	var data struct {
		Password *string `json:"vault_password"`
		SSHKey   *string `json:"ssh_private_key"`
		// Extra public key also installed on servers on request; an empty string removes it.
		ExtraKey *string `json:"extra_ssh_public_key"`
	}
	bodyObject(w, r, &data, nil)
	if data.Password == nil && data.SSHKey == nil && data.ExtraKey == nil {
		invalid("request")
	}
	if data.Password != nil && (!textLength(*data.Password, 1, 4096) || strings.TrimSpace(*data.Password) == "" ||
		strings.ContainsAny(*data.Password, "\r\n\x00")) {
		invalid("vault_password")
	}
	var sshKey string
	if data.SSHKey != nil {
		sshKey = strings.ReplaceAll(strings.TrimSpace(*data.SSHKey), "\r\n", "\n") + "\n"
		if !validAnsibleSSHIdentity(r.Context(), sshKey) {
			invalid("ssh_private_key")
		}
	}
	var extraKey string
	if data.ExtraKey != nil && strings.TrimSpace(*data.ExtraKey) != "" {
		var valid bool
		if extraKey, valid = cleanExtraSSHPublicKey(*data.ExtraKey); !valid {
			invalid("extra_ssh_public_key")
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
			if sshKey != "" {
				a.s.set(ansibleSSHKey, sshKey)
			}
			if data.ExtraKey != nil && extraKey == "" {
				a.s.exec("DELETE FROM settings WHERE key=?", extraSSHPublicKey)
			} else if extraKey != "" {
				a.s.set(extraSSHPublicKey, extraKey)
			}
		})
		return row{"ok": true}
	})
}

// extraSSHPublicKey is a user's own public key, for example from a laptop, that server
// registration can install next to the DNS Guard login key.
const extraSSHPublicKey = "extra_ssh_public_key"

// cleanExtraSSHPublicKey validates a single authorized_keys entry and keeps its comment.
func cleanExtraSSHPublicKey(value string) (string, bool) {
	value = strings.TrimSpace(value)
	key, valid := cleanSSHPublicKey(value)
	if !valid {
		return "", false
	}
	comment := strings.Join(strings.Fields(value)[2:], " ")
	if len(comment) > 256 || strings.ContainsFunc(comment, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", false
	}
	if comment != "" {
		key += " " + comment
	}
	return key, true
}

func extraSSHPublicKeyRow(key string) any {
	if key == "" {
		return nil
	}
	return row{"key": key, "fingerprint": managedServerFingerprint(key)}
}
