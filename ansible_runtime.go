package guard

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const bundledAnsibleDir = "/opt/dns-guard/ansible"

var managedSSHUser = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)
var managedHostLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

type ansibleRunner struct {
	repoDir, sshKey, vaultPasswordFile, timeout string
	store                                       *Store
}

func (a *ansibleRunner) createAnsibleWorkspace(ctx context.Context, knownHosts string) (string, error) {
	// The /tmp prefix also keeps the generated paths free of characters
	// interpreted by OpenSSH's option parser.
	work, err := os.MkdirTemp("/tmp", "dns-guard-ansible-")
	if err != nil {
		return "", errors.New("cannot create Ansible workspace")
	}
	// The workspace is HOME for Ansible, and the known_hosts module writes to ~/.ssh/known_hosts
	// by default without creating ~/.ssh. SSH itself keeps using the pinned file below.
	if err := os.Mkdir(filepath.Join(work, ".ssh"), 0o700); err != nil {
		_ = os.RemoveAll(work)
		return "", errors.New("cannot create Ansible workspace")
	}
	if err := a.prepareLoginKey(ctx, work); err != nil {
		_ = os.RemoveAll(work)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(work, "known_hosts"), []byte(knownHosts), 0o400); err != nil {
		_ = os.RemoveAll(work)
		return "", errors.New("cannot prepare Ansible SSH host key pins")
	}
	return work, nil
}

// ansibleSSHArgs keeps one multiplexed SSH connection per run in the private workspace.
// Playbooks that move sshd to another port (common's Port drop-in and reload) need the open
// master connection to survive the reload until they reconnect on the new port, as with
// Ansible's default ControlPersist.
func ansibleSSHArgs(hostKeys, id string, connectionAttempts int, controlPath string) string {
	return strings.Join(pinnedSSHOptions(hostKeys, id, connectionAttempts, "yes", controlPath), " ")
}

// pinnedSSHOptions disables connection sharing unless controlPath names a master socket.
func pinnedSSHOptions(hostKeys, id string, connectionAttempts int, batchMode, controlPath string) []string {
	control := []string{"-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no"}
	if controlPath != "" {
		control = []string{"-o", "ControlMaster=auto", "-o", "ControlPath=" + controlPath, "-o", "ControlPersist=60s"}
	}
	return append(control,
		"-F", "/dev/null", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+hostKeys,
		"-o", "HostKeyAlias="+id, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "VerifyHostKeyDNS=no",
		"-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no", "-o", "BatchMode="+batchMode, "-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none", "-o", "ForwardAgent=no", "-o", fmt.Sprintf("ConnectionAttempts=%d", connectionAttempts), "-o", "ProxyCommand=none",
	)
}

// closeAnsibleControlMasters stops the SSH master connections a run left in its workspace.
func closeAnsibleControlMasters(work string) {
	sockets, _ := filepath.Glob(filepath.Join(work, ansibleControlSocketPrefix+"*"))
	for _, socket := range sockets {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := ansibleCommand(ctx, "ssh", "-F", "/dev/null", "-o", "ControlPath="+socket, "-O", "exit", managedServerHostAlias)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + work}
		_ = cmd.Run()
		cancel()
	}
}

// ansibleControlSocketPrefix names master sockets; %C keeps the path short for Unix sockets.
const ansibleControlSocketPrefix = "cm-"

func (a *ansibleRunner) environment(work string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + work, "TMPDIR=" + work, "LC_ALL=C.UTF-8",
		"ANSIBLE_CONFIG=" + filepath.Join(work, "ansible.cfg"),
		"ANSIBLE_HOST_KEY_CHECKING=True", "ANSIBLE_RETRY_FILES_ENABLED=False",
	}
	if a.vaultPasswordFile != "" {
		env = append(env, "ANSIBLE_VAULT_PASSWORD_FILE="+a.vaultPasswordFile)
	}
	return env
}

func (a *ansibleRunner) loginPublicKey(ctx context.Context) (string, error) {
	if a == nil || !ansibleSupported {
		return "", errors.New("the Ansible runner is unavailable")
	}
	output, err := a.readLoginPublicKey(ctx)
	if err != nil {
		return "", err
	}
	if key, ok := cleanSSHPublicKey(string(output)); ok {
		return key, nil
	}
	return "", errors.New("cannot read the public SSH login key from ANSIBLE_SSH_KEY")
}

func (a *ansibleRunner) readLoginPublicKey(ctx context.Context) ([]byte, error) {
	keyPath := a.sshKey
	if !filepath.IsAbs(keyPath) {
		return nil, errors.New("ANSIBLE_SSH_KEY must point to an absolute path")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := ansibleCommand(ctx, "ssh-keygen", "-y", "-P", "", "-f", keyPath)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	keyError := errors.New("ANSIBLE_SSH_KEY must contain a usable unencrypted private key")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, keyError
	}
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, keyError
	}
	const limit = 16 << 10
	key, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	_ = stdout.Close()
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if readErr != nil || waitErr != nil || len(key) > limit {
		return nil, keyError
	}
	return key, nil
}

func cleanSSHPublicKey(value string) (string, bool) {
	if len(value) > 8192 || strings.ContainsAny(strings.TrimSpace(value), "\r\n") {
		return "", false
	}
	fields := strings.Fields(value)
	if len(fields) < 2 || !oneOf(fields[0], "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521") {
		return "", false
	}
	key, err := base64.StdEncoding.DecodeString(fields[1])
	prefixLength := len(fields[0]) + 4
	if err != nil || len(key) <= prefixLength || binary.BigEndian.Uint32(key[:4]) != uint32(len(fields[0])) ||
		string(key[4:prefixLength]) != fields[0] {
		return "", false
	}
	return strings.Join(fields[:2], " "), true
}
