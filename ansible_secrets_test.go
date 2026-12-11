package guard

import (
	"path/filepath"
	"testing"
)

func TestUpgradeRemovesRetiredAnsibleVaultFile(t *testing.T) {
	config := testConfig(filepath.Join(t.TempDir(), "guard.db"))
	app, err := New(config, Options{})
	if err != nil {
		t.Fatal(err)
	}
	app.s.set(retiredAnsibleVaultVariablesKey, "$ANSIBLE_VAULT;1.1;AES256\n6161\n")
	app.s.set(ansibleVaultPasswordKey, "vault-password")
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err = New(config, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	if app.s.get(retiredAnsibleVaultVariablesKey) != "" {
		t.Fatal("the retired Vault file with Grafana and Cloudflare tokens was kept")
	}
	if app.s.get(ansibleVaultPasswordKey) != "vault-password" {
		t.Fatal("the Vault password for the repository secrets was removed")
	}
}
