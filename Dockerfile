# syntax=docker/dockerfile:1.28.0
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine3.24 AS build
ARG TARGETARCH
ENV GOTOOLCHAIN=local
WORKDIR /src
RUN test "$TARGETARCH" = amd64 || (echo 'Only linux/amd64 images are supported' >&2; exit 1)
COPY go.mod go.sum ./
# Keep modules in an exported layer: GitHub's layer cache does not export cache mounts.
RUN go mod download
COPY *.go ./
COPY cmd/dns-guard ./cmd/dns-guard
RUN --mount=type=cache,id=guard-backend-go-build,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o /out/dns-guard ./cmd/dns-guard \
    && mkdir -p /out/data /out/tmp \
    && chown 10001:10001 /out/data \
    && chmod 700 /out/data \
    && chmod 1777 /out/tmp

FROM --platform=$BUILDPLATFORM alpine:3.24 AS ansible
ARG ANSIBLE_REVISION=b0da191de3c5227fff4b4df43702fca38ad7771b
RUN apk add --no-cache ansible-core ca-certificates git
COPY docker/public_group_vars.py /usr/local/lib/dns-guard/public_group_vars.py
WORKDIR /opt/dns-guard/ansible
# Export the Ansible roles, playbooks and shared assets. Group variables with plain-text
# secrets, unencrypted files in secrets/ and the upstream Grafana tokens are removed before
# this build step writes a layer.
RUN --mount=type=secret,id=ansible_repo_token,required=true set -eu; \
    source_dir=$(mktemp -d); \
    trap 'rm -rf "$source_dir"' EXIT; \
    git -C "$source_dir" init -q; \
    GIT_TERMINAL_PROMPT=0 git -C "$source_dir" \
        -c 'credential.helper=!f() { if [ "$1" = get ]; then printf "username=x-access-token\npassword=%s\n" "$(cat /run/secrets/ansible_repo_token)"; fi; }; f' \
        fetch -q --depth=1 https://github.com/mitetenov/ansible.git "$ANSIBLE_REVISION"; \
    set -- roles; \
    for asset in requirements.yml files playbooks inventory/group_vars secrets; do \
        if git -C "$source_dir" cat-file -e "FETCH_HEAD:$asset" 2>/dev/null; then set -- "$@" "$asset"; fi; \
    done; \
    git -C "$source_dir" archive -o "$source_dir/ansible-assets.tar" FETCH_HEAD "$@"; \
    tar -xf "$source_dir/ansible-assets.tar"; \
    find . -type f \( -name '.env' -o \( -name '.env.*' ! -name '.env.example' \) -o -name '*.pem' -o -name '*.key' \) -delete; \
    python3 -I /usr/local/lib/dns-guard/public_group_vars.py inventory/group_vars; \
    if [ -d secrets ]; then \
        find secrets -type f | while IFS= read -r file; do \
            if ! head -n 1 "$file" | grep -q '^\$ANSIBLE_VAULT;'; then \
                echo "WARNING: skipped $file: not encrypted with Ansible Vault" >&2; \
                rm -f "$file"; \
            fi; \
        done; \
    fi; \
    alloy=roles/common/templates/alloy/config.alloy.j2; \
    if [ -f "$alloy" ]; then \
        test "$(grep -Ec '^[[:space:]]*password[[:space:]]*=' "$alloy")" -eq 2; \
        sed -i \
            -e '/^prometheus\.remote_write "metrics_service" {$/,/^}$/s/^\([[:space:]]*password[[:space:]]*=[[:space:]]*\).*$/\1{{ grafana_cloud_prometheus_token | to_json }}/' \
            -e '/^loki\.write "grafana_cloud_loki" {$/,/^}$/s/^\([[:space:]]*password[[:space:]]*=[[:space:]]*\).*$/\1{{ grafana_cloud_loki_token | to_json }}/' \
            "$alloy"; \
        grep -Fq '{{ grafana_cloud_prometheus_token | to_json }}' "$alloy"; \
        grep -Fq '{{ grafana_cloud_loki_token | to_json }}' "$alloy"; \
        tasks=roles/common/tasks/alloy.yml; \
        sed -i '/^- name: Alloy config$/a\  no_log: true\n  diff: false' "$tasks"; \
        grep -Fqx '  no_log: true' "$tasks"; \
    fi; \
    git -C "$source_dir" rev-parse FETCH_HEAD > REVISION

RUN set -eu; \
    export ANSIBLE_ROLES_PATH="$PWD/roles" ANSIBLE_COLLECTIONS_PATH="$PWD/collections"; \
    if [ -f requirements.yml ]; then ansible-galaxy collection install -r requirements.yml -p ./collections; fi; \
    printf '[managed]\nexample-server ansible_connection=local\n' > /tmp/role-inventory; \
    for role_dir in roles/*; do \
        [ -d "$role_dir" ] || continue; \
        role=${role_dir##*/}; \
        printf '%s\n' "$role" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$' || continue; \
        printf '%s\n' '- hosts: managed' '  roles:' "    - $role" > /tmp/role.yml; \
        ansible-playbook -i /tmp/role-inventory --syntax-check /tmp/role.yml; \
    done; \
    for playbook in playbooks/*.yml playbooks/*.yaml; do \
        [ -f "$playbook" ] || continue; \
        ansible-playbook -i /tmp/role-inventory --syntax-check "$playbook"; \
    done; \
    rm -f /tmp/role-inventory /tmp/role.yml

FROM alpine:3.24
# Ansible keeps temporary files of tasks delegated to localhost in the user's passwd home,
# not in HOME, so the runtime user needs a writable home directory.
RUN apk add --no-cache ansible-core ca-certificates openssh-client-default openssh-keygen \
    && addgroup -S -g 10001 guard \
    && adduser -S -D -h /home/guard -u 10001 -G guard guard
COPY --link --from=build --chown=10001:10001 --chmod=0700 /out/data /data
COPY --link --from=build --chmod=1777 /out/tmp /tmp
COPY --link --from=ansible /opt/dns-guard/ansible /opt/dns-guard/ansible
# The binary changes most often; stable runtime files remain independent layers.
COPY --link --from=build /out/dns-guard /dns-guard
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/dns-guard", "--healthcheck"]
ENTRYPOINT ["/dns-guard"]
