package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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

// managedServerRunRequest selects either a single role or a repository playbook.
type managedServerRunRequest struct {
	Role       string `json:"role"`
	Playbook   string `json:"playbook"`
	Group      string `json:"group"`
	TemplateID string `json:"template_id"`
	Variables  string `json:"variables"`
}

type managedServerRun struct {
	role, playbook, group string
	vars                  row
}

func (m *managedServerRuns) start(id string, request managedServerRunRequest) any {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil || !ansibleSupported {
		fail(http.StatusServiceUnavailable, "запуск Ansible недоступен")
	}
	if (request.Role == "") == (request.Playbook == "") {
		fail(http.StatusUnprocessableEntity, "выберите роль или плейбук Ansible")
	}
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		fail(http.StatusServiceUnavailable, "ansible-playbook недоступен в backend")
	}
	runner := newManagedServerAnsible(m.a.s)
	plan := managedServerRun{role: request.Role, playbook: request.Playbook, group: request.Group}
	if plan.role != "" {
		roles, err := managedServerRoles(runner.repoDir)
		if err != nil {
			fail(http.StatusServiceUnavailable, err.Error())
		}
		if !slices.Contains(roles, plan.role) {
			invalid("role")
		}
		if plan.group != "" {
			invalid("group")
		}
	} else {
		playbooks, err := managedServerPlaybooks(runner.repoDir)
		if err != nil {
			fail(http.StatusServiceUnavailable, err.Error())
		}
		index := slices.IndexFunc(playbooks, func(p managedPlaybook) bool { return p.Name == plan.playbook })
		if index < 0 {
			invalid("playbook")
		}
		groups := playbooks[index].Groups
		if plan.group == "" && len(groups) == 1 {
			plan.group = groups[0]
		}
		if (plan.group == "") != (len(groups) == 0) || plan.group != "" && !slices.Contains(groups, plan.group) {
			fail(http.StatusUnprocessableEntity, "выберите группу inventory, для которой предназначен плейбук")
		}
	}
	vars, err := parseManagedAnsibleVars(runner.repoDir, request.Variables)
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
			fail(http.StatusConflict, "на этом сервере уже выполняется Ansible")
		}
		var templateName any
		plan.vars = row{}
		if request.TemplateID != "" {
			template := m.a.s.ansibleTemplate(request.TemplateID)
			if template == nil {
				fail(http.StatusNotFound, "шаблон переменных не найден")
			}
			templateVars, err := parseManagedAnsibleVars(runner.repoDir, str(template["variables"]))
			if err != nil {
				fail(http.StatusUnprocessableEntity, "шаблон «"+str(template["name"])+"»: "+err.Error())
			}
			maps.Copy(plan.vars, templateVars)
			templateName = template["name"]
		}
		// Variables entered for this run override the template.
		maps.Copy(plan.vars, vars)
		m.a.s.exec(`UPDATE managed_servers SET role=NULLIF(?,''),playbook=NULLIF(?,''),inventory_group=NULLIF(?,''),template_name=?,
 run_status='running',run_error=NULL,run_log=NULL,run_started_at=?,run_finished_at=NULL WHERE id=?`,
			plan.role, plan.playbook, plan.group, templateName, iso(time.Now()), id)
		return m.a.s.one("SELECT "+managedServerPublicColumns+" FROM managed_servers WHERE id=?", id)
	})
	m.done.Go(func() {
		ctx, cancel := context.WithTimeout(m.ctx, timeout)
		defer cancel()
		log := &managedRunLog{}
		stop, following := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(following)
			m.follow(id, log, stop)
		}()
		status, detail := "complete", ""
		if err := runManagedServerAnsible(ctx, runner, server, plan, log); err != nil {
			status, detail = "failed", err.Error()
			log.note("DNS Guard: " + detail)
		}
		close(stop)
		<-following
		m.a.withStore(func() any {
			m.a.s.exec(`UPDATE managed_servers SET run_status=?,run_error=NULLIF(?,''),run_finished_at=?,run_log=? WHERE id=?`,
				status, detail, iso(time.Now()), m.a.s.cipher.encrypt([]byte(log.text())), id)
			return nil
		})
	})
	return started
}

func runManagedServerAnsible(ctx context.Context, runner *ansibleRunner, server row, plan managedServerRun, log *managedRunLog) error {
	work, err := runner.createAnsibleWorkspace(ctx, managedServerHostAlias+" "+str(server["host_key"])+"\n")
	if err != nil {
		return errors.New("не удалось подготовить SSH-ключ Ansible")
	}
	defer os.RemoveAll(work)
	defer closeAnsibleControlMasters(work)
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
		"ansible_ssh_args": ansibleSSHArgs(filepath.Join(work, "known_hosts"), managedServerHostAlias, 1, filepath.Join(work, ansibleControlSocketPrefix+"%C")) +
			" -o PreferredAuthentications=publickey -o ConnectTimeout=8",
		"ansible_become": username != "root", "ansible_become_method": "sudo", "ansible_become_user": "root",
		"ansible_become_flags": "-H -n", "ansible_become_password": "",
		"stack_files_playbook_dir": filepath.Join(runner.repoDir, "files"),
	}
	// Defaults yield to the run variables, unlike hostVars. With a Cloudflare token,
	// certbot uses DNS-01, which does not depend on where the domain's A record points.
	defaults := row{}
	if vault.variables != "" {
		tokens, err := runner.readAnsibleVault(ctx, work, vault.variables)
		if err != nil {
			return err
		}
		for name, value := range tokens {
			hostVars[name] = value
		}
		if tokens[cloudflareVaultKey] != "" {
			defaults["ssl_bootstrap_strategy"] = "dns_cloudflare"
		}
	}
	// The ssl role loads secrets/cloudflare.yml itself; the run supplies the Vault password.
	if runner.vaultPasswordFile != "" && regularFile(filepath.Join(runner.repoDir, managedServerCloudflareSecrets)) {
		defaults["ssl_bootstrap_strategy"] = "dns_cloudflare"
	}
	files := map[string]any{}
	var playbook string
	if plan.role != "" {
		// A single role runs with extra vars, so the values beat role and group defaults.
		vars := maps.Clone(defaults)
		maps.Copy(vars, hostVars)
		maps.Copy(vars, plan.vars)
		files["inventory.yml"] = row{"all": row{"hosts": row{managedServerHostAlias: row{}}}}
		files["vars.json"] = vars
		// Roles find secrets/ through playbook_dir, as they do in repository playbooks.
		if err := linkManagedServerSecrets(work, runner.repoDir); err != nil {
			return errors.New("не удалось подготовить рабочий каталог Ansible")
		}
		files[filepath.Join("playbooks", "role.yml")] = []row{{"name": "DNS Guard", "hosts": managedServerHostAlias, "roles": []row{{"role": plan.role}}}}
		playbook = filepath.Join(work, "playbooks", "role.yml")
	} else {
		// A playbook gets the values as inventory host vars, like host_vars/<host>.yml: they override
		// group_vars, while the playbook's own set_fact calls (such as SSH port switching) still apply.
		vars := row{"node_initial_ssh_port": num(server["port"])}
		maps.Copy(vars, defaults)
		maps.Copy(vars, plan.vars)
		maps.Copy(vars, hostVars)
		host := row{managedServerHostAlias: vars}
		inventory := row{"hosts": host}
		if plan.group != "" {
			inventory = row{"children": row{plan.group: row{"hosts": host}}}
		}
		files["inventory.yml"] = row{"all": inventory}
		playbook = filepath.Join(runner.repoDir, "playbooks", plan.playbook)
	}
	for name, data := range files {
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
	args := []string{"--inventory", filepath.Join(work, "inventory.yml"), "--limit", managedServerHostAlias, "--forks", "1"}
	if plan.role != "" {
		args = append(args, "--extra-vars", "@"+filepath.Join(work, "vars.json"))
	}
	output, err := os.OpenFile(filepath.Join(work, "ansible.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return errors.New("не удалось подготовить журнал Ansible")
	}
	defer output.Close()
	log.attach(output.Name())
	defer log.detach()
	cmd := ansibleCommand(ctx, "ansible-playbook", append(args, "--", playbook)...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = work, output, output
	cmd.Env = append(runner.environment(work), "ANSIBLE_ROLES_PATH="+filepath.Join(runner.repoDir, "roles"),
		"ANSIBLE_COLLECTIONS_PATH="+filepath.Join(runner.repoDir, "collections"), "ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=False",
		"ANSIBLE_LOCAL_TEMP="+filepath.Join(work, "ansible-tmp"), "ANSIBLE_NOCOLOR=True", "PYTHONUNBUFFERED=1")
	if err := cmd.Run(); err != nil {
		failed, timedOut := "роль Ansible завершилась с ошибкой", "истекло время выполнения роли Ansible"
		if plan.playbook != "" {
			failed, timedOut = "плейбук Ansible завершился с ошибкой", "истекло время выполнения плейбука Ansible"
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New(timedOut)
		}
		if ctx.Err() != nil {
			return errors.New("запуск Ansible прерван")
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("%s (код %d)", failed, exit.ExitCode())
		}
		return errors.New("не удалось запустить Ansible")
	}
	return nil
}

const managedServerCloudflareSecrets = "secrets/cloudflare.yml"

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// linkManagedServerSecrets creates work/playbooks for the generated role playbook and links
// work/secrets to the repository's encrypted secrets, so playbook_dir/../secrets resolves.
func linkManagedServerSecrets(work, repo string) error {
	if err := os.Mkdir(filepath.Join(work, "playbooks"), 0o700); err != nil {
		return err
	}
	secrets := filepath.Join(repo, "secrets")
	if info, err := os.Stat(secrets); err != nil || !info.IsDir() {
		return nil
	}
	return os.Symlink(secrets, filepath.Join(work, "secrets"))
}

func linkManagedServerGroupVars(work, repo string) error {
	target := filepath.Join(work, "group_vars")
	if err := os.Mkdir(target, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(repo, "inventory", "group_vars"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		group := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".yml"), ".yaml"), ".json")
		if !managedInventoryName.MatchString(group) {
			continue
		}
		if err := os.Symlink(filepath.Join(repo, "inventory", "group_vars", name), filepath.Join(target, name)); err != nil {
			return err
		}
	}
	return nil
}
