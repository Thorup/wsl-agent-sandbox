#!/usr/bin/env bash
set -euo pipefail

POLICY_FILE="/etc/wsl-agent-sandbox/policy.json"

log() {
  echo "[install-tools] $*"
}

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[install-tools] ERROR: must run as root" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
unset BASH_ENV HTTP_PROXY HTTPS_PROXY http_proxy https_proxy

run_as_agent_no_proxy() {
  local cmd="$1"
  su -s /bin/bash - "${AGENT_NAME}" -c "unset BASH_ENV HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; ${cmd}"
}

flag() {
  local key="$1"
  local def="${2:-false}"
  python3 -c "import json; d=json.load(open('${POLICY_FILE}')); print('1' if d.get('packages', {}).get('${key}', ${def}) else '0')"
}

fetch_github_latest_json() {
  local repo="$1"
  local api_url="https://api.github.com/repos/${repo}/releases/latest"
  local -a auth_args=()
  if [[ -n "${GITHUB_TOKEN:-}" && "${GITHUB_TOKEN}" != sandbox-proxy-* ]]; then
    auth_args=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi

  local api_json=""
  if api_json="$(curl -fsSL --retry 3 --retry-delay 2 -H 'Accept: application/vnd.github+json' "${auth_args[@]}" "${api_url}" 2>/dev/null)"; then
    printf '%s' "${api_json}"
    return 0
  fi

  # Fallback: resolve latest tag via github.com HTML redirect + expanded_assets (avoids 60/hr API rate limit)
  local effective_url tag expanded_html
  effective_url="$(curl -fsSL --retry 3 --retry-delay 2 -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest")"
  tag="${effective_url##*/}"
  tag="${tag%%\?*}"
  if [[ -z "${tag}" || "${tag}" == "latest" ]]; then
    echo "[install-tools] ERROR: failed to resolve latest release tag for ${repo}" >&2
    return 1
  fi
  expanded_html="$(curl -fsSL --retry 3 --retry-delay 2 "https://github.com/${repo}/releases/expanded_assets/${tag}")"
  python3 -c '
import json, re, sys
repo, tag = sys.argv[1], sys.argv[2]
html = sys.stdin.read()
prefix = f"/{repo}/releases/download/{tag}/"
assets = []
seen = set()
for match in re.finditer(r"href=[\"\x27](" + re.escape(prefix) + r"[^\"\x27?#]+)", html):
    rel = match.group(1)
    if rel in seen:
        continue
    seen.add(rel)
    assets.append({
        "name": rel.rsplit("/", 1)[-1],
        "browser_download_url": "https://github.com" + rel,
    })
if not assets:
    sys.exit(1)
print(json.dumps({"tag_name": tag, "assets": assets}))
' "${repo}" "${tag}" <<< "${expanded_html}"
}

resolve_helm_latest_version() {
  local ver=""
  if ver="$(curl -fsSL --retry 3 --retry-delay 2 https://get.helm.sh/helm-latest-version 2>/dev/null | tr -d '[:space:]')" && [[ "${ver}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    printf '%s' "${ver}"
    return 0
  fi
  fetch_github_latest_json "helm/helm" | python3 -c "import json,sys; print(json.load(sys.stdin)['tag_name'])"
}

INSTALL_DOCKER_CLI="$(flag installDockerCli False)"
INSTALL_UV="$(flag installUv False)"
INSTALL_NODE="$(flag installNodeLts False)"
INSTALL_PNPM="$(flag installPnpm False)"
INSTALL_GEMINI="$(flag installGeminiCli False)"
INSTALL_CLAUDE="$(flag installClaudeCode False)"
INSTALL_KUBECTL="$(flag installKubectl False)"
INSTALL_AWS="$(flag installAwsCli False)"
INSTALL_GCLOUD="$(flag installGcloudCli False)"
INSTALL_AZURE="$(flag installAzureCli False)"
INSTALL_AZURE_DEVOPS="$(flag installAzureDevopsCli False)"
INSTALL_GH="$(flag installGithubCli False)"
INSTALL_JIRA="$(flag installJiraCli False)"
INSTALL_UPCTL="$(flag installUpctl False)"
INSTALL_DOTNET="$(flag installDotnetSdk False)"
INSTALL_RUST="$(flag installRust False)"
INSTALL_CODEX="$(flag installCodexCli False)"
INSTALL_OPENCODE="$(flag installOpenCode False)"
INSTALL_AIDER="$(flag installAider False)"
INSTALL_HELM="$(flag installHelm False)"
INSTALL_OPENTOFU="$(flag installOpenTofu False)"
INSTALL_TERRAFORM="$(flag installTerraform False)"
INSTALL_PLAYWRIGHT_CHROMIUM="$(flag installPlaywrightChromium False)"
INSTALL_PLAYWRIGHT_FIREFOX="$(flag installPlaywrightFirefox False)"
AGENT_NAME="$(python3 -c "import json; d=json.load(open('${POLICY_FILE}')); print(d['agentUser']['name'])")"

ARCH="$(dpkg --print-architecture)" # amd64 or arm64

# 1. Docker CLI + Compose + Buildx plugins (client-only, NO dockerd)
if [[ "${INSTALL_DOCKER_CLI}" == "1" ]] && ! command -v docker >/dev/null 2>&1; then
  log "Installing Docker CLI + Compose + Buildx plugins (client-only)..."
  install -m 0755 -d /etc/apt/keyrings
  if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
  fi
  # shellcheck source=/dev/null
  CODENAME="$(. /etc/os-release && echo "${VERSION_CODENAME:-resolute}")"
  DOCKER_SUITE="${CODENAME}"
  if ! curl -fsI "https://download.docker.com/linux/ubuntu/dists/${DOCKER_SUITE}/Release" >/dev/null 2>&1; then
    log "Docker apt suite '${DOCKER_SUITE}' not published yet; falling back to 'noble' for static Docker CLI packages."
    DOCKER_SUITE="noble"
  fi
  cat >/etc/apt/sources.list.d/docker.list <<EOF
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${DOCKER_SUITE} stable
EOF
  apt-get update -y
  apt-get install -y --no-install-recommends docker-ce-cli docker-compose-plugin docker-buildx-plugin
fi

# 2. uv (GitHub release tarball + SHA256 verification)
install_uv() {
  local bin_dir="${1:-/usr/local/bin}"
  local arch="${2:-${ARCH:-$(dpkg --print-architecture)}}"
  local uv_target="x86_64-unknown-linux-gnu"
  if [[ "${arch}" == "arm64" ]]; then
    uv_target="aarch64-unknown-linux-gnu"
  fi
  local archive_name="uv-${uv_target}.tar.gz"
  local checksum_name="${archive_name}.sha256"
  log "Installing uv (${uv_target}) into ${bin_dir} with SHA256 verification..."
  (
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    local release_json asset_url checksum_url uv_bin uvx_bin
    release_json="$(fetch_github_latest_json "astral-sh/uv")"
    asset_url="$(printf '%s' "${release_json}" | python3 -c "import json,sys; r=json.load(sys.stdin); print(next(a['browser_download_url'] for a in r['assets'] if a['name'] == sys.argv[1]))" "${archive_name}")"
    checksum_url="$(printf '%s' "${release_json}" | python3 -c "import json,sys; r=json.load(sys.stdin); print(next(a['browser_download_url'] for a in r['assets'] if a['name'] == sys.argv[1]))" "${checksum_name}")"
    curl -fsSL "${asset_url}" -o "${tmp_dir}/${archive_name}"
    curl -fsSL "${checksum_url}" -o "${tmp_dir}/${checksum_name}"
    (cd "${tmp_dir}" && sha256sum --check "${checksum_name}")
    tar -xzf "${tmp_dir}/${archive_name}" -C "${tmp_dir}"
    uv_bin="$(find "${tmp_dir}" -maxdepth 2 -type f -name uv | head -n 1)"
    uvx_bin="$(find "${tmp_dir}" -maxdepth 2 -type f -name uvx | head -n 1)"
    if [[ -z "${uv_bin}" ]]; then
      log "ERROR: uv binary missing from verified archive ${archive_name}" >&2
      exit 1
    fi
    install -d -m 0755 "${bin_dir}"
    install -o root -g root -m 0755 "${uv_bin}" "${bin_dir}/uv"
    if [[ -n "${uvx_bin}" ]]; then
      install -o root -g root -m 0755 "${uvx_bin}" "${bin_dir}/uvx"
    fi
  )
}

if [[ "${INSTALL_UV}" == "1" ]] && ! command -v uv >/dev/null 2>&1; then
  install_uv "/usr/local/bin" "${ARCH}"
fi

# 3. Node.js LTS (22.x) + pnpm + Gemini CLI + optional Claude Code
if [[ "${INSTALL_NODE}" == "1" ]]; then
  if id -u "${AGENT_NAME}" >/dev/null 2>&1; then
    AGENT_GID_VAL="$(id -g "${AGENT_NAME}")"
    for dir in \
      "/home/${AGENT_NAME}/.npm-global" \
      "/home/${AGENT_NAME}/.npm-global/bin" \
      "/home/${AGENT_NAME}/.local" \
      "/home/${AGENT_NAME}/.local/share" \
      "/home/${AGENT_NAME}/.local/share/pnpm"
    do
      install -d -o "${AGENT_NAME}" -g "${AGENT_GID_VAL}" -m 0755 "${dir}"
    done
  fi
  if ! command -v node >/dev/null 2>&1; then
    log "Installing Node.js LTS via NodeSource signed APT repository..."
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
    chmod a+r /etc/apt/keyrings/nodesource.gpg
    cat >/etc/apt/sources.list.d/nodesource.list <<EOF
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main
EOF
    apt-get update -y
    apt-get install -y --no-install-recommends nodejs
  fi
  if [[ "${INSTALL_PNPM}" == "1" ]] && ! command -v pnpm >/dev/null 2>&1; then
    log "Installing pnpm..."
    npm install -g pnpm
  fi
  if [[ "${INSTALL_GEMINI}" == "1" ]] && ! command -v gemini >/dev/null 2>&1; then
    log "Installing @google/gemini-cli..."
    npm install -g @google/gemini-cli
  fi
  if [[ "${INSTALL_CLAUDE}" == "1" ]] && ! command -v claude >/dev/null 2>&1; then
    log "Installing @anthropic-ai/claude-code..."
    npm install -g @anthropic-ai/claude-code
  fi
fi

# 4. Kubernetes CLI (kubectl) with SHA256 verification
if [[ "${INSTALL_KUBECTL}" == "1" ]] && ! command -v kubectl >/dev/null 2>&1; then
  log "Installing kubectl (${ARCH}) with SHA256 verification..."
  K8S_VER="$(curl -fsSL https://dl.k8s.io/release/stable.txt)"
  (
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    curl -fsSL "https://dl.k8s.io/release/${K8S_VER}/bin/linux/${ARCH}/kubectl" -o "${tmp_dir}/kubectl"
    curl -fsSL "https://dl.k8s.io/release/${K8S_VER}/bin/linux/${ARCH}/kubectl.sha256" -o "${tmp_dir}/kubectl.sha256"
    (cd "${tmp_dir}" && echo "$(cat kubectl.sha256)  kubectl" | sha256sum --check -)
    install -o root -g root -m 0755 "${tmp_dir}/kubectl" /usr/local/bin/kubectl
  )
  log "Installed kubectl ${K8S_VER}."
fi

# 5. AWS CLI v2 (aws) with official PGP signature verification
verify_aws_cli_zip_sig() {
  local zip_path="$1"
  local sig_path="$2"
  local tmp_dir="$3"
  local gnupg_home="${tmp_dir}/gnupg"
  local key_file="${tmp_dir}/aws-cli.asc"
  local expected_fpr="FB5DB77FD5C118B80511ADA8A6310ACC4672475C"
  mkdir -p "${gnupg_home}"
  chmod 0700 "${gnupg_home}"
  # Official AWS CLI Team public key (A6310ACC4672475C, expires 2027-07-01) from AWS CLI docs
  cat > "${key_file}" <<'EOF'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBF2Cr7UBEADJZHcgusOJl7ENSyumXh85z0TRV0xJorM2B/JL0kHOyigQluUG
ZMLhENaG0bYatdrKP+3H91lvK050pXwnO/R7fB/FSTouki4ciIx5OuLlnJZIxSzx
PqGl0mkxImLNbGWoi6Lto0LYxqHN2iQtzlwTVmq9733zd3XfcXrZ3+LblHAgEt5G
TfNxEKJ8soPLyWmwDH6HWCnjZ/aIQRBTIQ05uVeEoYxSh6wOai7ss/KveoSNBbYz
gbdzoqI2Y8cgH2nbfgp3DSasaLZEdCSsIsK1u05CinE7k2qZ7KgKAUIcT/cR/grk
C6VwsnDU0OUCideXcQ8WeHutqvgZH1JgKDbznoIzeQHJD238GEu+eKhRHcz8/jeG
94zkcgJOz3KbZGYMiTh277Fvj9zzvZsbMBCedV1BTg3TqgvdX4bdkhf5cH+7NtWO
lrFj6UwAsGukBTAOxC0l/dnSmZhJ7Z1KmEWilro/gOrjtOxqRQutlIqG22TaqoPG
fYVN+en3Zwbt97kcgZDwqbuykNt64oZWc4XKCa3mprEGC3IbJTBFqglXmZ7l9ywG
EEUJYOlb2XrSuPWml39beWdKM8kzr1OjnlOm6+lpTRCBfo0wa9F8YZRhHPAkwKkX
XDeOGpWRj4ohOx0d2GWkyV5xyN14p2tQOCdOODmz80yUTgRpPVQUtOEhXQARAQAB
tCFBV1MgQ0xJIFRlYW0gPGF3cy1jbGlAYW1hem9uLmNvbT6JAlQEEwEIAD4CGwMF
CwkIBwIGFQoJCAsCBBYCAwECHgECF4AWIQT7Xbd/1cEYuAURraimMQrMRnJHXAUC
akV0ygUJDqP4lQAKCRCmMQrMRnJHXFHjD/9eyZLYcKuQOlLvtqSDtUBiEZf6ZZjM
i3ygYH8rJNtuToUH+HvSpe819urJCquXhDrlK6N+aqW0hCLtNABJG/vsafIgvIYJ
hSGgpgtNnQyMV1jViRWqPjbouw8OkYKBThUfT1i2Y+wn58ifs6ODBCmTexWtXspA
Si+Gt49xDOW0APmbOPnI+a4HJW6tVEo6MWS0WjzpiBayR3d1A4pt4YrPfSdDgpLo
h2SLQqlRqvvVZJaWBjhkErNFpfsBA06sDcPEOb0G8LBUbR4WOcdvhe5LubJbZuxC
AG9kNPCVeQP1ixwjgjXKysaxeQ6rv0VzIQgRp6tLVLWhy6AKDNvLjFSsmXZ1Wl08
Y/RlOHXlzLuQMRE6sR1wOdRxc9TsrNWTGiBK65cvSWOy03JeBkQQ8pesqltiyxI9
U21kkgiXtTSKNGfKK8pO27D81YANhRqPK7iTp6kuFiY2WtOg90KTMNlIT+Ff85Y2
b1rHj6Z0SrCkJujhWk3IBPic/wJgz01LEc/OAdUPlby90RJZcIBhSlWhT7mXnXIO
c0HWlNQrns2s3CTyYwZSiSlYe9ApeLwhjDo8NhbFuCAy61l6O5UsR4AfZxx/rGKv
2wFb1/RN/P4gNe6vmxZAPjR0AQcwD3tc2McimOLr/22kmPz8IH3I0X7WoSFr0Biz
E91G7bb0hOb/cA==
=knv7
-----END PGP PUBLIC KEY BLOCK-----
EOF
  GNUPGHOME="${gnupg_home}" gpg --batch --import "${key_file}"
  local imported_fpr=""
  imported_fpr="$(GNUPGHOME="${gnupg_home}" gpg --batch --list-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')"
  if [[ "${imported_fpr}" != "${expected_fpr}" ]]; then
    log "ERROR: imported AWS CLI PGP key fingerprint mismatch: '${imported_fpr}'" >&2
    return 1
  fi
  GNUPGHOME="${gnupg_home}" gpg --batch --verify "${sig_path}" "${zip_path}"
}

install_aws_cli() {
  local install_dir="${1:-/usr/local/aws-cli}"
  local bin_dir="${2:-/usr/local/bin}"
  local arch="${3:-${ARCH:-$(dpkg --print-architecture)}}"
  local aws_arch="x86_64"
  if [[ "${arch}" == "arm64" ]]; then
    aws_arch="aarch64"
  fi
  log "Installing AWS CLI v2 (${aws_arch}) with PGP verification..."
  (
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    local base_url="https://awscli.amazonaws.com/awscli-exe-linux-${aws_arch}.zip"
    curl -fsSL "${base_url}" -o "${tmp_dir}/awscliv2.zip"
    curl -fsSL "${base_url}.sig" -o "${tmp_dir}/awscliv2.zip.sig"
    verify_aws_cli_zip_sig "${tmp_dir}/awscliv2.zip" "${tmp_dir}/awscliv2.zip.sig" "${tmp_dir}"
    unzip -q "${tmp_dir}/awscliv2.zip" -d "${tmp_dir}"
    "${tmp_dir}/aws/install" --bin-dir "${bin_dir}" --install-dir "${install_dir}" --update
  )
}

if [[ "${INSTALL_AWS}" == "1" ]] && ! command -v aws >/dev/null 2>&1; then
  install_aws_cli "/usr/local/aws-cli" "/usr/local/bin" "${ARCH}"
  log "Installed $(aws --version 2>&1)."
fi

# 6. Google Cloud CLI (gcloud + gke-gcloud-auth-plugin)
if [[ "${INSTALL_GCLOUD}" == "1" ]] && ! command -v gcloud >/dev/null 2>&1; then
  log "Installing Google Cloud CLI (google-cloud-cli + gke-gcloud-auth-plugin)..."
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg | gpg --dearmor --yes -o /etc/apt/keyrings/cloud.google.gpg
  chmod a+r /etc/apt/keyrings/cloud.google.gpg
  cat >/etc/apt/sources.list.d/google-cloud-sdk.list <<'EOF'
deb [signed-by=/etc/apt/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main
EOF
  apt-get update -y
  apt-get install -y --no-install-recommends google-cloud-cli google-cloud-cli-gke-gcloud-auth-plugin
  log "Installed $(gcloud version --format='value(Google Cloud SDK)' 2>/dev/null || echo 'google-cloud-cli')."
fi

# 7. .NET SDK (LTS) + optional side-by-side channels installed globally to /usr/local/share/dotnet (+ user-space ~/.dotnet/tools on PATH)
install_dotnet_toolchains() {
  local policy_file="$1"
  local install_dir="${2:-/usr/local/share/dotnet}"
  local bin_link="${3:-/usr/local/bin/dotnet}"
  local installer_url="${4:-https://dot.net/v1/dotnet-install.sh}"
  (
    local dotnet_bin="${install_dir}/dotnet"
    local installer_bin=""
    local tmp_dir=""
    trap 'rm -rf "${tmp_dir:-}"' EXIT

    if [[ ! -x "${dotnet_bin}" ]]; then
      log "Installing .NET SDK (LTS) to ${install_dir}..."
      tmp_dir="$(mktemp -d)"
      installer_bin="${tmp_dir}/dotnet-install.sh"
      # NOTE: dot.net/v1/dotnet-install.sh publishes no companion .sha256/.sig;
      # relies on HTTPS/TLS inside an isolated subshell temp directory.
      curl -fsSL "${installer_url}" -o "${installer_bin}"
      chmod +x "${installer_bin}"
      mkdir -p "${install_dir}"
      "${installer_bin}" --channel LTS --install-dir "${install_dir}" --no-path
      ln -sf "${dotnet_bin}" "${bin_link}"
      log "Installed .NET SDK $("${bin_link}" --version 2>&1)."
    fi

    # 7b. Optional side-by-side .NET SDK channels (e.g., ["8.0"])
    local -a dotnet_channels=()
    mapfile -t dotnet_channels < <(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
channels = d.get("packages", {}).get("dotnetChannels")
if channels is None:
    sys.exit(0)
if not isinstance(channels, list):
    print(f"[install-tools] WARN: packages.dotnetChannels must be an array; ignoring {type(channels).__name__}.", file=sys.stderr)
    sys.exit(0)
for ch in channels:
    if ch is not None:
        print(str(ch))
' "${policy_file}")

    if [[ "${#dotnet_channels[@]}" -gt 0 ]]; then
      local installed_sdks=""
      if [[ -x "${dotnet_bin}" ]]; then
        installed_sdks="$("${dotnet_bin}" --list-sdks 2>/dev/null || true)"
      fi

      local ch escaped_ch
      for ch in "${dotnet_channels[@]}"; do
        if [[ ! "${ch}" =~ ^[0-9]+\.[0-9]+$ ]]; then
          log "WARN: skipping invalid packages.dotnetChannels entry '${ch}' (expected '<major>.<minor>', e.g. '8.0')."
          continue
        fi
        escaped_ch="${ch//./\\.}"
        if printf '%s\n' "${installed_sdks}" | grep -qE "^${escaped_ch}\."; then
          continue
        fi
        log "Installing additional .NET SDK channel ${ch} to ${install_dir}..."
        if [[ -z "${installer_bin}" ]]; then
          tmp_dir="$(mktemp -d)"
          installer_bin="${tmp_dir}/dotnet-install.sh"
          curl -fsSL "${installer_url}" -o "${installer_bin}"
          chmod +x "${installer_bin}"
        fi
        mkdir -p "${install_dir}"
        "${installer_bin}" --channel "${ch}" --install-dir "${install_dir}" --no-path
        ln -sf "${dotnet_bin}" "${bin_link}"
        installed_sdks="$("${dotnet_bin}" --list-sdks 2>/dev/null || true)"
        log "Installed .NET SDK channel ${ch}."
      done
    fi
  )
}

if [[ "${INSTALL_DOTNET}" == "1" ]]; then
  install_dotnet_toolchains "${POLICY_FILE}"
fi

# 8. Rust toolchain (rustup, rustc, cargo, clippy, rustfmt) owned by agent user in $HOME
install_rust_toolchain() {
  local arch="${1:-${ARCH:-$(dpkg --print-architecture)}}"
  local agent_name="${2:-${AGENT_NAME}}"
  local dist_base_url="${3:-https://static.rust-lang.org/rustup/dist}"
  local rust_target="x86_64-unknown-linux-gnu"
  if [[ "${arch}" == "arm64" ]]; then
    rust_target="aarch64-unknown-linux-gnu"
  fi
  log "Installing Rust (${rust_target}, SHA256-verified rustup-init + stable + clippy + rustfmt) for user '${agent_name}'..."
  (
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    local init_url="${dist_base_url}/${rust_target}/rustup-init"
    local init_bin="${tmp_dir}/rustup-init"
    curl -fsSL "${init_url}" -o "${init_bin}"
    curl -fsSL "${init_url}.sha256" -o "${init_bin}.sha256"
    local expected_sha=""
    expected_sha="$(awk '{print $1; exit}' "${init_bin}.sha256")"
    if [[ ! "${expected_sha}" =~ ^[0-9a-fA-F]{64}$ ]]; then
      log "ERROR: invalid rustup-init checksum from ${init_url}.sha256" >&2
      exit 1
    fi
    printf '%s  rustup-init\n' "${expected_sha}" | (cd "${tmp_dir}" && sha256sum --check -)
    chmod 0755 "${tmp_dir}" "${init_bin}"
    AGENT_NAME="${agent_name}" run_as_agent_no_proxy "\"${init_bin}\" -y --no-modify-path --profile default -c clippy -c rustfmt"
  )
}

if [[ "${INSTALL_RUST}" == "1" ]] && [[ ! -x "/home/${AGENT_NAME}/.cargo/bin/rustc" ]]; then
  install_rust_toolchain "${ARCH}" "${AGENT_NAME}"
  # shellcheck disable=SC2016 # $HOME expands inside the target user's shell
  log "Installed $(su -s /bin/bash - "${AGENT_NAME}" -c '"$HOME/.cargo/bin/rustc" --version && "$HOME/.cargo/bin/cargo" --version' | tr '\n' ' ')."
fi

# 9. UpCloud CLI (upctl) from official GitHub releases with SHA256 verification
if [[ "${INSTALL_UPCTL}" == "1" ]] && ! command -v upctl >/dev/null 2>&1; then
  UPCTL_ARCH="x86_64"
  if [[ "${ARCH}" == "arm64" ]]; then
    UPCTL_ARCH="arm64"
  fi
  log "Installing UpCloud CLI (upctl, ${UPCTL_ARCH}) with SHA256 verification..."
  (
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    RELEASE_JSON="$(fetch_github_latest_json "UpCloudLtd/upcloud-cli")"
    ASSET_URL="$(printf '%s' "${RELEASE_JSON}" | python3 -c "import json,sys; r=json.load(sys.stdin); print(next(a['browser_download_url'] for a in r['assets'] if a['name'].endswith('_linux_${UPCTL_ARCH}.tar.gz')))")"
    CHECKSUMS_URL="$(printf '%s' "${RELEASE_JSON}" | python3 -c "import json,sys; r=json.load(sys.stdin); print(next(a['browser_download_url'] for a in r['assets'] if a['name'].endswith('checksums.txt')))")"
    ASSET_NAME="$(basename "${ASSET_URL}")"
    curl -fsSL "${ASSET_URL}" -o "${tmp_dir}/${ASSET_NAME}"
    curl -fsSL "${CHECKSUMS_URL}" -o "${tmp_dir}/checksums.txt"
    (cd "${tmp_dir}" && sha256sum -c --ignore-missing checksums.txt)
    tar -xzf "${tmp_dir}/${ASSET_NAME}" -C "${tmp_dir}"
    UPCTL_BIN="$(find "${tmp_dir}" -maxdepth 3 -type f -name upctl | head -n 1)"
    install -o root -g root -m 0755 "${UPCTL_BIN}" /usr/local/bin/upctl
  )
  log "Installed $(/usr/local/bin/upctl version 2>&1 | head -n 1)."
fi

# 10. GitHub CLI (gh) from official GitHub APT repository
if [[ "${INSTALL_GH}" == "1" ]] && ! command -v gh >/dev/null 2>&1; then
  log "Installing GitHub CLI (gh)..."
  install -m 0755 -d /etc/apt/keyrings
  if [[ ! -f /etc/apt/keyrings/githubcli-archive-keyring.gpg ]]; then
    curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /etc/apt/keyrings/githubcli-archive-keyring.gpg
    chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg
  fi
  cat >/etc/apt/sources.list.d/github-cli.list <<EOF
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main
EOF
  apt-get update -y
  apt-get install -y --no-install-recommends gh
  log "Installed $(gh --version 2>&1 | head -n 1)."
fi

# 11. Microsoft Azure CLI (az) from official Microsoft APT repository
if [[ "${INSTALL_AZURE}" == "1" || "${INSTALL_AZURE_DEVOPS}" == "1" ]] && ! command -v az >/dev/null 2>&1; then
  log "Installing Microsoft Azure CLI (az)..."
  install -m 0755 -d /etc/apt/keyrings
  if [[ ! -f /etc/apt/keyrings/microsoft.gpg ]]; then
    curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor --yes -o /etc/apt/keyrings/microsoft.gpg
    chmod a+r /etc/apt/keyrings/microsoft.gpg
  fi
  # shellcheck source=/dev/null
  CODENAME="$(. /etc/os-release && echo "${VERSION_CODENAME:-resolute}")"
  AZ_SUITE="${CODENAME}"
  if ! curl -fsI "https://packages.microsoft.com/repos/azure-cli/dists/${AZ_SUITE}/Release" >/dev/null 2>&1; then
    log "Azure CLI apt suite '${AZ_SUITE}' not published yet; falling back to 'noble'."
    AZ_SUITE="noble"
  fi
  cat >/etc/apt/sources.list.d/azure-cli.list <<EOF
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/microsoft.gpg] https://packages.microsoft.com/repos/azure-cli/ ${AZ_SUITE} main
EOF
  apt-get update -y
  apt-get install -y --no-install-recommends azure-cli
  log "Installed $(az version --output json 2>/dev/null | jq -r '"azure-cli " + (."azure-cli" // "")' || echo 'azure-cli')."
fi

# 12. Azure DevOps CLI (azure-devops extension for az) installed for agent user
if [[ "${INSTALL_AZURE_DEVOPS}" == "1" ]] && command -v az >/dev/null 2>&1; then
  if ! su -s /bin/bash - "${AGENT_NAME}" -c 'az extension show --name azure-devops >/dev/null 2>&1'; then
    log "Installing Azure DevOps CLI extension (azure-devops) for user '${AGENT_NAME}'..."
    run_as_agent_no_proxy 'az extension add --name azure-devops --yes'
    log "Installed Azure DevOps CLI extension ($(su -s /bin/bash - "${AGENT_NAME}" -c 'az extension show --name azure-devops --query version -o tsv' 2>/dev/null || echo 'azure-devops'))."
  fi
fi

# 13. Jira CLI (jira, ankitpokhrel/jira-cli) from official GitHub releases with SHA256 verification
if [[ "${INSTALL_JIRA}" == "1" ]] && ! command -v jira >/dev/null 2>&1; then
  JIRA_ARCH="x86_64"
  if [[ "${ARCH}" == "arm64" ]]; then
    JIRA_ARCH="arm64"
  fi
  log "Installing Jira CLI (jira, ${JIRA_ARCH}) with SHA256 verification..."
  (
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    RELEASE_JSON="$(fetch_github_latest_json "ankitpokhrel/jira-cli")"
    ASSET_URL="$(printf '%s' "${RELEASE_JSON}" | python3 -c "import json,sys; r=json.load(sys.stdin); print(next(a['browser_download_url'] for a in r['assets'] if a['name'].endswith('_linux_${JIRA_ARCH}.tar.gz')))")"
    CHECKSUMS_URL="$(printf '%s' "${RELEASE_JSON}" | python3 -c "import json,sys; r=json.load(sys.stdin); print(next(a['browser_download_url'] for a in r['assets'] if a['name'].endswith('checksums.txt')))")"
    ASSET_NAME="$(basename "${ASSET_URL}")"
    curl -fsSL "${ASSET_URL}" -o "${tmp_dir}/${ASSET_NAME}"
    curl -fsSL "${CHECKSUMS_URL}" -o "${tmp_dir}/checksums.txt"
    (cd "${tmp_dir}" && sha256sum -c --ignore-missing checksums.txt)
    tar -xzf "${tmp_dir}/${ASSET_NAME}" -C "${tmp_dir}"
    JIRA_BIN="$(find "${tmp_dir}" -maxdepth 3 -type f -name jira | head -n 1)"
    install -o root -g root -m 0755 "${JIRA_BIN}" /usr/local/bin/jira
  )
  log "Installed $(/usr/local/bin/jira version 2>&1 | head -n 1)."
fi

# 14. Additional AI Coding Agents (Codex CLI, OpenCode, Aider)
if [[ "${INSTALL_CODEX}" == "1" ]]; then
  if [[ "${INSTALL_NODE}" != "1" ]] || ! command -v npm >/dev/null 2>&1; then
    log "WARNING: installCodexCli is enabled but Node.js/npm is unavailable (installNodeLts=${INSTALL_NODE}); skipping Codex CLI install."
  elif ! command -v codex >/dev/null 2>&1; then
    log "Installing @openai/codex..."
    npm install -g @openai/codex
  fi
fi

if [[ "${INSTALL_OPENCODE}" == "1" ]]; then
  if [[ "${INSTALL_NODE}" != "1" ]] || ! command -v npm >/dev/null 2>&1; then
    log "WARNING: installOpenCode is enabled but Node.js/npm is unavailable (installNodeLts=${INSTALL_NODE}); skipping OpenCode install."
  elif ! command -v opencode >/dev/null 2>&1; then
    log "Installing opencode-ai..."
    npm install -g opencode-ai
  fi
fi

if [[ "${INSTALL_AIDER}" == "1" ]]; then
  if [[ "${INSTALL_UV}" != "1" ]] || ! command -v uv >/dev/null 2>&1; then
    log "WARNING: installAider is enabled but uv is unavailable (installUv=${INSTALL_UV}); skipping Aider install."
  elif [[ ! -x "/home/${AGENT_NAME}/.local/bin/aider" ]]; then
    log "Installing aider-chat via uv (Python 3.12) for '${AGENT_NAME}'..."
    # aider-chat requires Python <3.13; use uv-managed Python 3.12 on Ubuntu 26.04.
    run_as_agent_no_proxy 'uv tool install --python 3.12 aider-chat'
  fi
fi

# 15. Helm (official release tarball with SHA256 verification)
if [[ "${INSTALL_HELM}" == "1" ]] && ! command -v helm >/dev/null 2>&1; then
  log "Installing Helm (${ARCH}) with SHA256 verification..."
  (
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir}"' EXIT
    HELM_VER="$(resolve_helm_latest_version)"
    HELM_TAR="helm-${HELM_VER}-linux-${ARCH}.tar.gz"
    curl -fsSL "https://get.helm.sh/${HELM_TAR}" -o "${tmp_dir}/${HELM_TAR}"
    curl -fsSL "https://get.helm.sh/${HELM_TAR}.sha256sum" -o "${tmp_dir}/${HELM_TAR}.sha256sum"
    (cd "${tmp_dir}" && sha256sum --check "${HELM_TAR}.sha256sum")
    tar -xzf "${tmp_dir}/${HELM_TAR}" -C "${tmp_dir}"
    install -o root -g root -m 0755 "${tmp_dir}/linux-${ARCH}/helm" /usr/local/bin/helm
  )
  log "Installed $(/usr/local/bin/helm version --short 2>&1)."
fi

# 16. OpenTofu (official signed APT repository)
if [[ "${INSTALL_OPENTOFU}" == "1" ]] && ! command -v tofu >/dev/null 2>&1; then
  log "Installing OpenTofu via official signed APT repository..."
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://get.opentofu.org/opentofu.gpg -o /etc/apt/keyrings/opentofu.gpg
  curl -fsSL https://packages.opentofu.org/opentofu/tofu/gpgkey | gpg --dearmor --yes -o /etc/apt/keyrings/opentofu-repo.gpg
  chmod a+r /etc/apt/keyrings/opentofu.gpg /etc/apt/keyrings/opentofu-repo.gpg
  cat >/etc/apt/sources.list.d/opentofu.list <<'EOF'
deb [signed-by=/etc/apt/keyrings/opentofu.gpg,/etc/apt/keyrings/opentofu-repo.gpg] https://packages.opentofu.org/opentofu/tofu/any/ any main
EOF
  apt-get update -y
  apt-get install -y --no-install-recommends tofu
  log "Installed $(tofu version 2>&1 | head -n 1)."
fi

resolve_terraform_suite() {
  local codename="${1:-}"
  if [[ -z "${codename}" ]]; then
    # shellcheck source=/dev/null
    codename="$(. /etc/os-release && echo "${VERSION_CODENAME:-resolute}")"
  fi
  local suite="${codename}"
  if ! curl -fsI "https://apt.releases.hashicorp.com/dists/${suite}/Release" >/dev/null 2>&1; then
    log "HashiCorp apt suite '${suite}' not published yet; falling back to 'noble'."
    suite="noble"
  fi
  printf '%s' "${suite}"
}

# 16b. Terraform (official HashiCorp signed APT repository)
if [[ "${INSTALL_TERRAFORM}" == "1" ]] && ! command -v terraform >/dev/null 2>&1; then
  log "Installing Terraform via official HashiCorp signed APT repository..."
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://apt.releases.hashicorp.com/gpg | gpg --dearmor --yes -o /etc/apt/keyrings/hashicorp-archive-keyring.gpg
  chmod a+r /etc/apt/keyrings/hashicorp-archive-keyring.gpg
  # shellcheck source=/dev/null
  CODENAME="$(. /etc/os-release && echo "${VERSION_CODENAME:-resolute}")"
  TF_SUITE="$(resolve_terraform_suite "${CODENAME}")"
  cat >/etc/apt/sources.list.d/hashicorp.list <<EOF
deb [arch=${ARCH} signed-by=/etc/apt/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com ${TF_SUITE} main
EOF
  apt-get update -y
  apt-get install -y --no-install-recommends terraform
  log "Installed $(terraform version 2>&1 | head -n 1)."
fi

# 17. Headless Playwright browsers (Chromium / Firefox) + system dependencies
if [[ "${INSTALL_PLAYWRIGHT_CHROMIUM}" == "1" || "${INSTALL_PLAYWRIGHT_FIREFOX}" == "1" ]]; then
  if [[ "${INSTALL_NODE}" != "1" ]] || ! command -v npm >/dev/null 2>&1; then
    log "WARNING: Playwright browser installation is enabled but Node.js/npm is unavailable (installNodeLts=${INSTALL_NODE}); skipping Playwright install."
  else
    if ! command -v playwright >/dev/null 2>&1; then
      log "Installing global playwright CLI..."
      npm install -g playwright
    fi
    PW_CACHE="/home/${AGENT_NAME}/.cache/ms-playwright"
    if [[ "${INSTALL_PLAYWRIGHT_CHROMIUM}" == "1" ]] && ! compgen -G "${PW_CACHE}/chromium-*" >/dev/null; then
      log "Installing Playwright Chromium + system dependencies..."
      playwright install-deps chromium
      run_as_agent_no_proxy 'playwright install chromium'
    fi
    if [[ "${INSTALL_PLAYWRIGHT_FIREFOX}" == "1" ]] && ! compgen -G "${PW_CACHE}/firefox-*" >/dev/null; then
      log "Installing Playwright Firefox + system dependencies..."
      playwright install-deps firefox
      run_as_agent_no_proxy 'playwright install firefox'
    fi
  fi
fi
