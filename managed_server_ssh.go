package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func scanManagedServerHostKey(ctx context.Context, address managedServerAddress) (string, error) {
	if !ansibleSupported {
		return "", errors.New("подключение по SSH недоступно на этой платформе")
	}
	cmd := ansibleCommand(ctx, "ssh-keyscan", "-T", "6", "-p", strconv.Itoa(address.port), "-t", "ed25519,ecdsa,rsa", "--", address.host)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
	output, err := cmd.Output()
	if err == nil {
		keys := map[string]string{}
		for line := range strings.Lines(string(output)) {
			fields := strings.Fields(line)
			if len(fields) == 3 {
				if key, valid := cleanSSHPublicKey(fields[1] + " " + fields[2]); valid {
					keys[fields[1]] = key
				}
			}
		}
		for _, kind := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"} {
			if key := keys[kind]; key != "" {
				return key, nil
			}
		}
	}
	return "", errors.New("не удалось получить SSH-ключ хоста. Проверьте адрес и порт")
}

func managedServerFingerprint(key string) string {
	_, encoded, _ := strings.Cut(key, " ")
	data, _ := base64.StdEncoding.DecodeString(encoded)
	digest := sha256.Sum256(data)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

// installManagedServerKeys appends each public key read from stdin to authorized_keys,
// skipping keys already present with any options or comment.
const installManagedServerKeys = `set -euf
umask 077
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
key_file="$HOME/.ssh/authorized_keys"
touch "$key_file"
chmod 600 "$key_file"
if [ -s "$key_file" ] && [ -n "$(tail -c 1 "$key_file")" ]; then
    printf '\n' >> "$key_file"
fi
while IFS= read -r public_key; do
    [ -n "$public_key" ] || continue
    set -- $public_key
    if ! awk -v t="$1" -v k="$2" '{for (i = 1; i < NF; i++) if ($i == t && $(i + 1) == k) found = 1} END {exit !found}' "$key_file"; then
        printf '%s\n' "$public_key" >> "$key_file"
    fi
done
`

// registerManagedServerSSH installs the DNS Guard login key and any extraKeys with the
// password, then checks a public-key login.
func registerManagedServerSSH(ctx context.Context, store *Store, address managedServerAddress, username, password, hostKey string, extraKeys ...string) error {
	runner := newManagedServerAnsible(store)
	work, err := runner.createAnsibleWorkspace(ctx, managedServerHostAlias+" "+hostKey+"\n")
	if err != nil {
		return errors.New("не удалось подготовить SSH-ключ Ansible")
	}
	defer os.RemoveAll(work)
	identity := &ansibleRunner{sshKey: filepath.Join(work, "login_key")}
	key, err := identity.loginPublicKey(ctx)
	if err != nil {
		return errors.New("не удалось прочитать SSH-ключ Ansible")
	}
	askpass, closePassword, err := managedServerAskpass(ctx, work, password)
	if err != nil {
		return errors.New("не удалось подготовить вход по паролю")
	}
	base := []string{"-T", "-p", strconv.Itoa(address.port), "-l", username, "-o", "ConnectTimeout=8", "-o", "ClearAllForwardings=yes"}
	knownHosts := filepath.Join(work, "known_hosts")
	passwordArgs := append(pinnedSSHOptions(knownHosts, managedServerHostAlias, 1, "no", ""), base...)
	passwordArgs = append(passwordArgs, "-o", "NumberOfPasswordPrompts=1", "-o", "PreferredAuthentications=password,keyboard-interactive",
		"-o", "PubkeyAuthentication=no", "--", address.host, "sh -c '"+strings.ReplaceAll(installManagedServerKeys, "'", "'\"'\"'")+"'")
	install := ansibleCommand(ctx, "ssh", passwordArgs...)
	install.Env = append([]string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}, askpass...)
	install.Stdin = strings.NewReader(strings.Join(append([]string{key}, extraKeys...), "\n") + "\n")
	err = install.Run()
	closePassword()
	if err != nil {
		return errors.New("не удалось установить SSH-ключ. Проверьте данные для входа и отпечаток SSH-хоста")
	}
	if err := managedServerKeyLogin(ctx, work, address, username); err != nil {
		return errors.New("ключ записан, но сервер отклонил проверочный SSH-вход по ключу")
	}
	return nil
}

// verifyManagedServerHostKey checks a replacement host key with a fresh public-key login
// that trusts only that key, before it replaces the pinned one. It returns the port that
// accepted the login: a reinstalled server is back on the default port.
func verifyManagedServerHostKey(ctx context.Context, store *Store, address managedServerAddress, username, hostKey string) (int, error) {
	work, err := newManagedServerAnsible(store).createAnsibleWorkspace(ctx, managedServerHostAlias+" "+hostKey+"\n")
	if err != nil {
		return 0, errors.New("не удалось подготовить SSH-ключ Ansible")
	}
	defer os.RemoveAll(work)
	port, err := locateManagedServerSSH(ctx, work, address, username)
	if err != nil {
		return 0, errors.New("не удалось войти по SSH-ключу с новым ключом хоста. Проверьте отпечаток и доступ к серверу")
	}
	return port, nil
}

// managedServerKeyLogin runs `true` over SSH with the workspace login key and pinned host key.
// Its error is a message for the panel that names the reason when ssh reports a known one.
func managedServerKeyLogin(ctx context.Context, work string, address managedServerAddress, username string) error {
	args := append(pinnedSSHOptions(filepath.Join(work, "known_hosts"), managedServerHostAlias, 1, "yes", ""),
		"-T", "-p", strconv.Itoa(address.port), "-l", username, "-o", "ConnectTimeout=8", "-o", "ClearAllForwardings=yes",
		"-i", filepath.Join(work, "login_key"), "-o", "PreferredAuthentications=publickey", "--", address.host, "true")
	cmd := ansibleCommand(ctx, "ssh", args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		switch output := stderr.String(); {
		case strings.Contains(output, "Host key verification failed"):
			return errors.New("ключ SSH-хоста не совпадает с закреплённым")
		case strings.Contains(output, "Permission denied"):
			return errors.New("сервер отклонил вход по SSH-ключу")
		default:
			return errors.New("нет соединения с сервером")
		}
	}
	return nil
}

func managedServerAskpass(ctx context.Context, work, password string) ([]string, func(), error) {
	pipe := filepath.Join(work, "ssh-password")
	cmd := ansibleCommand(ctx, "mkfifo", "-m", "600", pipe)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if err := cmd.Run(); err != nil {
		return nil, nil, err
	}
	helper := filepath.Join(work, "askpass")
	const script = `#!/bin/sh
IFS= read -r password < "$DNS_GUARD_SSH_PASSWORD_PIPE" || exit 1
rm -f -- "$DNS_GUARD_SSH_PASSWORD_PIPE"
printf '%s\n' "$password"
`
	if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
		return nil, nil, err
	}
	// Open both ends so the password can wait in the pipe buffer for the askpass helper.
	f, err := os.OpenFile(pipe, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	if _, err := f.WriteString(password + "\n"); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return []string{"SSH_ASKPASS=" + helper, "SSH_ASKPASS_REQUIRE=force", "DNS_GUARD_SSH_PASSWORD_PIPE=" + pipe}, func() { _ = f.Close() }, nil
}
