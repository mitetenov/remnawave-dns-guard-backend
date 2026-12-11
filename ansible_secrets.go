package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	ansibleVaultPasswordKey  = "ansible_vault_password"
	ansibleVaultVariablesKey = "ansible_vault_variables"
	ansibleSSHKey            = "ansible_ssh_private_key"
	grafanaSharedKey         = "common_alloy_grafana_token"
	grafanaPrometheusKey     = "grafana_cloud_prometheus_token"
	grafanaLokiKey           = "grafana_cloud_loki_token"
	// Name used by the ssl role, so one Vault file serves both the repository and DNS Guard.
	cloudflareVaultKey = "ssl_certbot_cloudflare_api_token"
)

// ansibleVaultKeys lists the values DNS Guard reads from the decrypted Vault file.
var ansibleVaultKeys = []string{grafanaSharedKey, grafanaPrometheusKey, grafanaLokiKey, cloudflareVaultKey}

var (
	ansibleVaultHeader  = regexp.MustCompile(`^\$ANSIBLE_VAULT;(1\.1;AES256|1\.2;AES256;[^;\r\n\x00]+)$`)
	ansibleVaultPayload = regexp.MustCompile(`^[0-9a-fA-F\r\n]+$`)
	vaultToken          = regexp.MustCompile(`^[A-Za-z0-9_.+/=-]+$`)
)

type ansibleVaultSettings struct {
	password, variables string
}

func validAnsibleVaultFile(file string) bool {
	header, body, ok := strings.Cut(file, "\n")
	return ok && len(file) <= 64<<10 && ansibleVaultHeader.MatchString(strings.TrimSuffix(header, "\r")) &&
		strings.TrimSpace(body) != "" && ansibleVaultPayload.MatchString(body)
}

func (a *ansibleRunner) vaultSettings() ansibleVaultSettings {
	if a == nil || a.store == nil {
		return ansibleVaultSettings{}
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	return ansibleVaultSettings{
		password:  a.store.get(ansibleVaultPasswordKey),
		variables: a.store.get(ansibleVaultVariablesKey),
	}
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

func (a *ansibleRunner) readAnsibleVault(ctx context.Context, work, encrypted string) (map[string]string, error) {
	file := filepath.Join(work, "variables.vault")
	if err := os.WriteFile(file, []byte(encrypted), 0o600); err != nil {
		return nil, errors.New("cannot prepare Ansible Vault variables")
	}
	cmd := ansibleCommand(ctx, "ansible-vault", "view", file)
	cmd.Dir, cmd.Env = work, a.environment(work)
	plain, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("не удалось расшифровать Vault-файл Ansible. Проверьте файл и пароль в настройках Ansible")
	}
	return parseAnsibleVault(plain)
}

// parseAnsibleVault returns the Grafana tokens, which are required, and the Cloudflare
// API token when the file has one.
func parseAnsibleVault(plain []byte) (map[string]string, error) {
	formatError := errors.New("в расшифрованном Vault-файле Ansible укажите общий токен common_alloy_grafana_token или оба токена grafana_cloud_prometheus_token и grafana_cloud_loki_token. Допустимые форматы YAML, JSON и строки ключ=значение")
	tokens := parseAnsibleVaultJSON(plain)
	if tokens == nil {
		tokens = parseAnsibleVaultYAML(plain)
	}
	if tokens == nil {
		tokens = parseAnsibleVaultAssignments(plain)
	}
	prometheus, loki := tokens[grafanaPrometheusKey], tokens[grafanaLokiKey]
	if prometheus == "" && loki == "" {
		prometheus, loki = tokens[grafanaSharedKey], tokens[grafanaSharedKey]
	}
	for _, token := range []string{prometheus, loki} {
		if !validVaultToken(token) {
			return nil, formatError
		}
	}
	result := map[string]string{grafanaPrometheusKey: prometheus, grafanaLokiKey: loki}
	if cloudflare := tokens[cloudflareVaultKey]; cloudflare != "" {
		if !validVaultToken(cloudflare) {
			return nil, errors.New("значение ssl_certbot_cloudflare_api_token в Vault-файле Ansible не похоже на токен Cloudflare API")
		}
		result[cloudflareVaultKey] = cloudflare
	}
	return result, nil
}

func validVaultToken(token string) bool {
	return len(token) <= 4096 && vaultToken.MatchString(token)
}

func parseAnsibleVaultJSON(plain []byte) map[string]string {
	var values map[string]any
	if json.Unmarshal(plain, &values) != nil {
		return nil
	}
	tokens := make(map[string]string, len(ansibleVaultKeys))
	for _, key := range ansibleVaultKeys {
		if value, ok := values[key].(string); ok {
			tokens[key] = value
		}
	}
	return tokens
}

func parseAnsibleVaultYAML(plain []byte) map[string]string {
	var values map[string]yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(plain))
	if decoder.Decode(&values) != nil || decoder.Decode(&yaml.Node{}) != io.EOF {
		return nil
	}
	tokens := make(map[string]string, len(ansibleVaultKeys))
	for _, key := range ansibleVaultKeys {
		value, exists := values[key]
		if !exists {
			continue
		}
		if value.Kind == yaml.AliasNode {
			value = *value.Alias
		}
		if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
			return nil
		}
		tokens[key] = value.Value
	}
	return tokens
}

func parseAnsibleVaultAssignments(plain []byte) map[string]string {
	tokens := make(map[string]string, len(ansibleVaultKeys))
	for rawLine := range strings.SplitSeq(string(plain), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !slices.Contains(ansibleVaultKeys, key) {
			return nil
		}
		if _, exists := tokens[key]; exists {
			return nil
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[0] == value[len(value)-1] {
			value = value[1 : len(value)-1]
		}
		tokens[key] = value
	}
	return tokens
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
