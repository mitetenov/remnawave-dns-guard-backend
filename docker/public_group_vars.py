#!/usr/bin/env python3
"""Remove inventory group_vars files with plain-text secrets before they enter the public image.

Values encrypted with Ansible Vault (inline !vault or whole-file) and Jinja references stay.
The run decrypts them with the Vault password saved in the panel. Values are never printed.
"""
import os
import re
import sys

import yaml

SECRET_NAME = re.compile(r"(^|_)(secret|password|passwd|token|jwt|key|hash|credentials)$", re.IGNORECASE)
TEMPLATE = re.compile(r"\{\{.*\}\}", re.DOTALL)


class Vaulted(str):
    pass


class Loader(yaml.SafeLoader):
    pass


Loader.add_constructor("!vault", lambda loader, node: Vaulted(loader.construct_scalar(node)))
Loader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))


def plain_secret(value, name="", secret=False):
    """Return the variable name that holds a plain-text secret, or None."""
    if isinstance(value, Vaulted) or value is None or isinstance(value, bool):
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            found = plain_secret(item, str(key), secret or bool(SECRET_NAME.search(str(key))))
            if found:
                return found if name == "" else name + "." + found
        return None
    if isinstance(value, list):
        for item in value:
            if plain_secret(item, name, secret):
                return name
        return None
    text = str(value).strip()
    return name if secret and text and not TEMPLATE.fullmatch(text) else None


def check(path):
    with open(path, "rb") as source:
        data = source.read()
    if data.lstrip().startswith(b"$ANSIBLE_VAULT;"):
        return None
    try:
        documents = list(yaml.load_all(data.decode("utf-8"), Loader=Loader))
    except (UnicodeDecodeError, yaml.YAMLError):
        return "the file is not valid YAML"
    for document in documents:
        found = plain_secret(document)
        if found:
            return "plain-text secret in " + found
    return None


def main(root):
    if not os.path.isdir(root):
        return
    for directory, _, files in os.walk(root):
        for name in sorted(files):
            path = os.path.join(directory, name)
            reason = check(path)
            if reason:
                os.remove(path)
                print(f"WARNING: skipped {path}: {reason}. Encrypt it with ansible-vault to include it.", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1])
