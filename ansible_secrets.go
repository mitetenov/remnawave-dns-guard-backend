package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ansibleVaultPasswordKey = "ansible_vault_password"
	// Former Vault file with Grafana and Cloudflare tokens; the repository's secrets/ replaced it.
	retiredAnsibleVaultVariablesKey = "ansible_vault_variables"
	ansibleSSHKey                   = "ansible_ssh_private_key"
)

// vaultPassword returns the Vault password from the Ansible settings. It decrypts the
// repository's secrets/ files that the roles load themselves.
func (a *ansibleRunner) vaultPassword() string {
	if a == nil || a.store == nil {
		return ""
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	return a.store.get(ansibleVaultPasswordKey)
}

func (a *ansibleRunner) withVaultPassword(work, password string) (*ansibleRunner, error) {
	if password == "" {
		return a, nil
	}
	runner := *a
	runner.vaultPasswordFile = filepath.Join(work, "vault_password")
	if err := os.WriteFile(runner.vaultPasswordFile, []byte(password+"\n"), 0o600); err != nil {
		return nil, errors.New("cannot prepare Ansible Vault password file")
	}
	return &runner, nil
}

func (a *ansibleRunner) prepareLoginKey(ctx context.Context, work string) error {
	path := filepath.Join(work, "login_key")
	keyError := errors.New("cannot prepare Ansible SSH identity")
	if a.sshKey != "" {
		if err := os.Symlink(a.sshKey, path); err != nil {
			return keyError
		}
		return nil
	}
	if a.store == nil {
		return keyError
	}
	key := a.store.ansibleSSHIdentity("")
	if key == "" {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		cmd := ansibleCommand(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dns-guard-ansible", "-f", path)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		if err := cmd.Run(); err != nil {
			return keyError
		}
		generated, err := os.ReadFile(path)
		if err != nil || len(generated) == 0 {
			return keyError
		}
		key = a.store.ansibleSSHIdentity(string(generated))
	}
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		return keyError
	}
	return nil
}

func (s *Store) ansibleSSHIdentity(candidate string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key := s.get(ansibleSSHKey); key != "" {
		return key
	}
	if candidate != "" {
		s.set(ansibleSSHKey, candidate)
	}
	return candidate
}

func validAnsibleSSHIdentity(ctx context.Context, key string) bool {
	if !ansibleSupported || len(key) > 16<<10 || strings.ContainsRune(key, '\x00') {
		return false
	}
	work, err := os.MkdirTemp("/tmp", "dns-guard-ssh-import-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(work)
	path := filepath.Join(work, "login_key")
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		return false
	}
	runner := &ansibleRunner{sshKey: path}
	_, err = runner.loginPublicKey(ctx)
	return err == nil
}
