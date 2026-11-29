package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"
)

var managedServerRoleName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

func newManagedServerAnsible(store *Store) *ansibleRunner {
	return &ansibleRunner{
		repoDir: env("ANSIBLE_REPO_DIR", bundledAnsibleDir), sshKey: os.Getenv("ANSIBLE_SSH_KEY"),
		vaultPasswordFile: os.Getenv("ANSIBLE_VAULT_PASSWORD_FILE"), timeout: env("ANSIBLE_TIMEOUT", "20m"), store: store,
	}
}

func managedServerRoles(repo string) ([]string, error) {
	if !filepath.IsAbs(repo) {
		return nil, errors.New("для Ansible нужен абсолютный путь к репозиторию")
	}
	base := filepath.Join(repo, "roles")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, errors.New("репозиторий ролей Ansible недоступен")
	}
	roles := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !managedServerRoleName.MatchString(entry.Name()) {
			continue
		}
		if hasAnsibleRoleLayout(filepath.Join(base, entry.Name())) {
			roles = append(roles, entry.Name())
		}
	}
	return roles, nil
}

func hasAnsibleRoleLayout(path string) bool {
	for _, subdir := range []string{"tasks", "handlers", "defaults", "vars", "meta", "files", "templates"} {
		if entry, err := os.Stat(filepath.Join(path, subdir)); err == nil && entry.IsDir() {
			return true
		}
	}
	return false
}

type managedServerRuns struct {
	a      *App
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	done   sync.WaitGroup
}

func newManagedServerRuns(a *App) *managedServerRuns {
	ctx, cancel := context.WithCancel(context.Background())
	return &managedServerRuns{a: a, ctx: ctx, cancel: cancel}
}

func (m *managedServerRuns) close() {
	m.mu.Lock()
	m.cancel()
	m.mu.Unlock()
	m.done.Wait()
}

func (m *managedServerRuns) start(id, role, variables string) any {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil || !ansibleSupported {
		fail(http.StatusServiceUnavailable, "запуск Ansible недоступен")
	}
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		fail(http.StatusServiceUnavailable, "ansible-playbook недоступен в backend")
	}
	runner := newManagedServerAnsible(m.a.s)
	roles, err := managedServerRoles(runner.repoDir)
	if err != nil {
		fail(http.StatusServiceUnavailable, err.Error())
	}
	if !slices.Contains(roles, role) {
		invalid("role")
	}
	vars, err := parseManagedAnsibleVars(runner.repoDir, variables)
	if err != nil {
		fail(http.StatusUnprocessableEntity, err.Error())
	}
	timeout, err := time.ParseDuration(runner.timeout)
	if err != nil || timeout <= 0 {
		fail(http.StatusServiceUnavailable, "неверно задан таймаут Ansible в backend")
	}
	var server row
	started := m.a.withStore(func() any {
		server = m.a.s.one("SELECT * FROM managed_servers WHERE id=?", id)
		if server == nil {
			fail(http.StatusNotFound, "сервер не найден")
		}
		if str(server["run_status"]) == "running" {
			fail(http.StatusConflict, "на этом сервере уже выполняется роль Ansible")
		}
		m.a.s.exec(`UPDATE managed_servers SET role=?,run_status='running',run_error=NULL,run_started_at=?,run_finished_at=NULL WHERE id=?`, role, iso(time.Now()), id)
		return m.a.s.one("SELECT "+managedServerPublicColumns+" FROM managed_servers WHERE id=?", id)
	})
	m.done.Go(func() {
		ctx, cancel := context.WithTimeout(m.ctx, timeout)
		defer cancel()
		status, detail := "complete", ""
		if err := runManagedServerRole(ctx, runner, server, role, vars); err != nil {
			status, detail = "failed", err.Error()
		}
		m.a.withStore(func() any {
			m.a.s.exec(`UPDATE managed_servers SET run_status=?,run_error=NULLIF(?,''),run_finished_at=? WHERE id=?`, status, detail, iso(time.Now()), id)
			return nil
		})
	})
	return started
}

func runManagedServerRole(ctx context.Context, runner *ansibleRunner, server row, role string, vars row) error {
	work, err := runner.createAnsibleWorkspace(ctx, managedServerHostAlias+" "+str(server["host_key"])+"\n")
	if err != nil {
		return errors.New("не удалось подготовить SSH-ключ Ansible")
	}
	defer os.RemoveAll(work)
	if err := linkManagedServerGroupVars(work, runner.repoDir); err != nil {
		return errors.New("не удалось загрузить общие переменные Ansible")
	}
	vault := runner.vaultSettings()
	runner, err = runner.withVaultPassword(work, vault.password)
	if err != nil {
		return err
	}
	username := str(server["username"])
	hostVars := row{
		"ansible_host": str(server["host"]), "ansible_port": num(server["port"]), "ansible_user": username,
		"ansible_connection": "ssh", "ansible_ssh_private_key_file": filepath.Join(work, "login_key"),
		"ansible_ssh_args": ansibleSSHArgs(filepath.Join(work, "known_hosts"), managedServerHostAlias, 1) +
			" -o PreferredAuthentications=publickey -o ConnectTimeout=8",
		"ansible_become": username != "root", "ansible_become_method": "sudo", "ansible_become_user": "root",
		"ansible_become_flags": "-H -n", "ansible_become_password": "",
		"stack_files_playbook_dir": filepath.Join(runner.repoDir, "files"),
	}
	if vault.variables != "" {
		tokens, err := runner.readAlloyVault(ctx, work, vault.variables)
		if err != nil {
			return err
		}
		for name, value := range tokens {
			hostVars[name] = value
		}
	}
	for name, value := range vars {
		hostVars[name] = value
	}
	inventory := row{"all": row{"hosts": row{managedServerHostAlias: row{}}}}
	play := row{"name": "DNS Guard", "hosts": managedServerHostAlias, "roles": []row{{"role": role}}}
	for name, data := range map[string]any{"inventory.yml": inventory, "role.yml": []row{play}, "vars.json": hostVars} {
		contents, err := json.Marshal(data)
		if err != nil {
			return errors.New("не удалось подготовить параметры Ansible")
		}
		if err := os.WriteFile(filepath.Join(work, name), contents, 0o600); err != nil {
			return errors.New("не удалось подготовить рабочий каталог Ansible")
		}
	}
	const config = "[defaults]\ninject_facts_as_vars = false\ninterpreter_python = auto_silent\n\n[inventory]\nenable_plugins = yaml\nany_unparsed_is_failed = true\n"
	if err := os.WriteFile(filepath.Join(work, "ansible.cfg"), []byte(config), 0o600); err != nil {
		return errors.New("не удалось подготовить конфигурацию Ansible")
	}
	cmd := ansibleCommand(ctx, "ansible-playbook", "--inventory", filepath.Join(work, "inventory.yml"), "--limit", managedServerHostAlias,
		"--extra-vars", "@"+filepath.Join(work, "vars.json"), "--forks", "1", "--", filepath.Join(work, "role.yml"))
	cmd.Dir = work
	cmd.Env = append(runner.environment(work), "ANSIBLE_ROLES_PATH="+filepath.Join(runner.repoDir, "roles"),
		"ANSIBLE_COLLECTIONS_PATH="+filepath.Join(runner.repoDir, "collections"), "ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=False",
		"ANSIBLE_LOCAL_TEMP="+filepath.Join(work, "ansible-tmp"))
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("истекло время выполнения роли Ansible")
		}
		if ctx.Err() != nil {
			return errors.New("запуск Ansible прерван")
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("роль Ansible завершилась с ошибкой (код %d)", exit.ExitCode())
		}
		return errors.New("не удалось запустить Ansible")
	}
	return nil
}

func linkManagedServerGroupVars(work, repo string) error {
	target := filepath.Join(work, "group_vars")
	if err := os.Mkdir(target, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"all", "all.yml", "all.yaml"} {
		source := filepath.Join(repo, "inventory", "group_vars", name)
		if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := os.Symlink(source, filepath.Join(target, name)); err != nil {
			return err
		}
	}
	return nil
}
