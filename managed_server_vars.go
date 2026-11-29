package guard

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

var ansibleVariableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func parseManagedAnsibleVars(repo, input string) (row, error) {
	if strings.TrimSpace(input) == "" {
		return nil, nil
	}
	if len(input) > 64<<10 {
		return nil, errors.New("YAML-переменные занимают больше 64 КиБ")
	}
	format := errors.New("укажите переменные как один YAML-словарь с обычными значениями")
	var document yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(input))
	if decoder.Decode(&document) != nil || decoder.Decode(&yaml.Node{}) != io.EOF || len(document.Content) != 1 {
		return nil, format
	}
	node := document.Content[0]
	if node.Kind != yaml.MappingNode || !validManagedAnsibleValue(node, 0) {
		return nil, format
	}
	vars := row{}
	if node.Decode(&vars) != nil {
		return nil, format
	}
	for name, value := range vars {
		if !ansibleVariableName.MatchString(name) {
			return nil, format
		}
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "ansible_") || strings.HasPrefix(lower, "inventory_") ||
			oneOf(lower, "hostvars", "groups", "group_names", "playbook_dir", "role_name", "role_names", "role_path", "omit", "stack_files_playbook_dir") {
			return nil, errors.New("служебные переменные Ansible задаются настройками сервера и репозитория")
		}
		// These variables select controller-side sources in the repository's stack roles.
		var sourceRoot string
		switch name {
		case "stack_files_src":
			sourceRoot = filepath.Join(repo, "files")
		case "stack_nodes_nginx_default_template":
			sourceRoot = filepath.Join(repo, "roles", "stack_nodes", "templates")
		}
		if sourceRoot != "" {
			path, ok := managedAnsibleSourcePath(repo, sourceRoot, str(value))
			if !ok {
				return nil, errors.New("путь к файлам стека или шаблону должен указывать на существующий ресурс в Ansible-репозитории")
			}
			vars[name] = path
		}
	}
	if _, err := json.Marshal(vars); err != nil {
		return nil, format
	}
	return vars, nil
}

func validManagedAnsibleValue(node *yaml.Node, depth int) bool {
	if depth > 20 || node.Anchor != "" {
		return false
	}
	switch node.Kind {
	case yaml.MappingNode:
		if node.ShortTag() != "!!map" {
			return false
		}
		for i, child := range node.Content {
			if i%2 == 0 && (child.Kind != yaml.ScalarNode || child.ShortTag() != "!!str") || !validManagedAnsibleValue(child, depth+1) {
				return false
			}
		}
	case yaml.SequenceNode:
		if node.ShortTag() != "!!seq" {
			return false
		}
		for _, child := range node.Content {
			if !validManagedAnsibleValue(child, depth+1) {
				return false
			}
		}
	case yaml.ScalarNode:
		return oneOf(node.ShortTag(), "!!null", "!!bool", "!!int", "!!float", "!!str") &&
			!strings.Contains(node.Value, "{{") && !strings.Contains(node.Value, "{%") && !strings.Contains(node.Value, "{#")
	default:
		return false
	}
	return true
}

func managedAnsibleSourcePath(repo, root, path string) (string, bool) {
	if path == "" {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", false
	}
	choices := []string{path}
	if !filepath.IsAbs(path) {
		choices = []string{filepath.Join(root, path), filepath.Join(repo, path)}
	}
	for _, choice := range choices {
		resolved, err := filepath.EvalSymlinks(choice)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(resolvedRoot, resolved)
		if err == nil && filepath.IsLocal(rel) {
			if info, err := os.Stat(resolved); err == nil && (info.Mode().IsRegular() || info.IsDir()) {
				return resolved, true
			}
		}
	}
	return "", false
}
