package guard

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	managedPlaybookName  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\.ya?ml$`)
	managedInventoryName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// managedPlaybook is a top-level playbook from the repository's playbooks/ directory.
// Groups lists the inventory groups its plays target; a run places the server in one of them.
type managedPlaybook struct {
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

func managedServerPlaybooks(repo string) ([]managedPlaybook, error) {
	if !filepath.IsAbs(repo) {
		return nil, errors.New("для Ansible нужен абсолютный путь к репозиторию")
	}
	if info, err := os.Stat(repo); err != nil || !info.IsDir() {
		return nil, errors.New("репозиторий Ansible недоступен")
	}
	base := filepath.Join(repo, "playbooks")
	entries, err := os.ReadDir(base)
	if errors.Is(err, os.ErrNotExist) {
		return []managedPlaybook{}, nil
	} else if err != nil {
		return nil, errors.New("каталог плейбуков Ansible недоступен")
	}
	playbooks := []managedPlaybook{}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !managedPlaybookName.MatchString(entry.Name()) {
			continue
		}
		targets := managedPlaybookTargets{groups: map[string]bool{}}
		if !targets.read(base, entry.Name(), 0, map[string]bool{}) || !targets.runnable() {
			continue
		}
		groups := make([]string, 0, len(targets.groups))
		for group := range targets.groups {
			groups = append(groups, group)
		}
		slices.Sort(groups)
		playbooks = append(playbooks, managedPlaybook{Name: entry.Name(), Groups: groups})
	}
	return playbooks, nil
}

type managedPlaybookTargets struct {
	groups map[string]bool
	all    bool
}

func (t *managedPlaybookTargets) runnable() bool { return t.all || len(t.groups) > 0 }

// read collects the inventory groups targeted by a playbook and the playbooks it imports.
// It returns false for files that are not readable playbooks.
func (t *managedPlaybookTargets) read(base, name string, depth int, visited map[string]bool) bool {
	if depth > 8 || visited[name] {
		return depth <= 8
	}
	visited[name] = true
	file, err := os.Open(filepath.Join(base, name))
	if err != nil {
		return false
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(contents) > 1<<20 {
		return false
	}
	var plays []map[string]any
	if yaml.Unmarshal(contents, &plays) != nil || len(plays) == 0 {
		return false
	}
	for _, play := range plays {
		if play == nil {
			return false
		}
		imported, hasImport := play["import_playbook"]
		if value, ok := play["ansible.builtin.import_playbook"]; ok {
			imported, hasImport = value, true
		}
		if hasImport {
			path, _ := imported.(string)
			path = filepath.Clean(filepath.Join(filepath.Dir(name), path))
			if strings.Contains(path, "{{") || !filepath.IsLocal(path) || !managedPlaybookName.MatchString(filepath.Base(path)) ||
				!t.read(base, path, depth+1, visited) {
				return false
			}
			continue
		}
		switch hosts := play["hosts"].(type) {
		case string:
			t.addPattern(hosts)
		case []any:
			for _, item := range hosts {
				if pattern, ok := item.(string); ok {
					t.addPattern(pattern)
				}
			}
		}
	}
	return true
}

func (t *managedPlaybookTargets) addPattern(pattern string) {
	if strings.Contains(pattern, "{{") {
		return
	}
	for _, token := range strings.FieldsFunc(pattern, func(r rune) bool { return r == ':' || r == ',' }) {
		token = strings.TrimSpace(token)
		switch {
		case token == "all" || token == "*":
			t.all = true
		case oneOf(token, "localhost", "ungrouped"):
		case managedInventoryName.MatchString(token):
			// Exclusions (!group) and intersections (&group) never make the server a target.
			t.groups[token] = true
		}
	}
}
