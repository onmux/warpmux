#!/usr/bin/env bash
set -euo pipefail

readonly REPO="onmux/warpmux"
readonly BIN_NAME="warpmux"
readonly API_BASE="https://api.github.com/repos/${REPO}"

# Colors (disabled when not a TTY or NO_COLOR is set)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  readonly RED='\033[0;31m'
  readonly GREEN='\033[0;32m'
  readonly YELLOW='\033[0;33m'
  readonly BLUE='\033[0;34m'
  readonly BOLD='\033[1m'
  readonly RESET='\033[0m'
else
  readonly RED='' GREEN='' YELLOW='' BLUE='' BOLD='' RESET=''
fi

info()    { printf '%b[*]%b %s\n' "${BLUE}" "${RESET}" "$*"; }
success() { printf '%b[+]%b %s\n' "${GREEN}" "${RESET}" "$*"; }
warn()    { printf '%b[!]%b %s\n' "${YELLOW}" "${RESET}" "$*"; }
error()   { printf '%b[-]%b %s\n' "${RED}" "${RESET}" "$*" >&2; }

TMP_DIR=""
cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT INT TERM

is_termux() {
  [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d "/data/data/com.termux/files/usr" ]]
}

resolve_paths() {
  if is_termux; then
    PLATFORM="termux"
    PREFIX_DIR="${PREFIX:-/data/data/com.termux/files/usr}"
    INSTALL_DIR="${PREFIX_DIR}/bin"
    META_DIR="${PREFIX_DIR}/etc/${BIN_NAME}"
  else
    PLATFORM="unix"
    if [[ "$(id -u)" -eq 0 ]] || [[ -w "/usr/local/bin" ]]; then
      INSTALL_DIR="/usr/local/bin"
      META_DIR="/usr/local/etc/${BIN_NAME}"
    else
      INSTALL_DIR="${HOME}/.local/bin"
      META_DIR="${HOME}/.local/share/${BIN_NAME}"
    fi
  fi
  INSTALL_PATH="${INSTALL_DIR}/${BIN_NAME}"
  VERSION_FILE="${META_DIR}/${BIN_NAME}.version"
}

check_dependencies() {
  local missing=()
  local dep
  for dep in curl tar grep sed awk; do
    command -v "${dep}" >/dev/null 2>&1 || missing+=("${dep}")
  done

  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    missing+=("coreutils")
  fi

  if [[ ${#missing[@]} -gt 0 ]]; then
    if is_termux; then
      info "Installing Termux deps: ${missing[*]}"
      pkg update -y >/dev/null
      pkg install -y "${missing[@]}"
    else
      error "Missing tools: ${missing[*]}"
      error "Install them via your package manager."
      exit 1
    fi
  fi
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print tolower($1)}'
  else
    shasum -a 256 "${file}" | awk '{print tolower($1)}'
  fi
}

detect_libc() {
  if [[ -f /etc/alpine-release ]]; then
    echo "musl"
    return
  fi
  if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
    echo "musl"
    return
  fi
  echo "gnu"
}

detect_asset() {
  local os arch libc
  os="$(uname -s)"
  arch="$(uname -m)"

  if is_termux; then
    case "${arch}" in
      aarch64|arm64)      echo "${BIN_NAME}-android-arm64.tar.gz" ;;
      armv7l|armv8l|arm)  echo "${BIN_NAME}-android-armv7.tar.gz" ;;
      x86_64|amd64)       echo "${BIN_NAME}-android-x86_64.tar.gz" ;;
      *)                  echo "unsupported" ;;
    esac
    return
  fi

  case "${os}" in
    Darwin)
      case "${arch}" in
        arm64|aarch64)    echo "${BIN_NAME}-macos-arm64.tar.gz" ;;
        x86_64|amd64)     echo "${BIN_NAME}-macos-x86_64.tar.gz" ;;
        *)                echo "unsupported" ;;
      esac
      ;;
    Linux)
      libc="$(detect_libc)"
      case "${arch}" in
        x86_64|amd64)
          if [[ "${libc}" == "musl" ]]; then
            echo "${BIN_NAME}-linux-x86_64-musl.tar.gz"
          else
            echo "${BIN_NAME}-linux-x86_64.tar.gz"
          fi
          ;;
        aarch64|arm64)
          if [[ "${libc}" == "musl" ]]; then
            echo "${BIN_NAME}-linux-arm64-musl.tar.gz"
          else
            echo "${BIN_NAME}-linux-arm64.tar.gz"
          fi
          ;;
        armv7l|armhf|arm)
          echo "${BIN_NAME}-linux-armv7-musl.tar.gz"
          ;;
        *)
          echo "unsupported"
          ;;
      esac
      ;;
    *)
      echo "unsupported"
      ;;
  esac
}

fetch_release_json() {
  local tag="$1"
  local url
  if [[ "${tag}" == "latest" ]]; then
    url="${API_BASE}/releases/latest"
  else
    url="${API_BASE}/releases/tags/${tag}"
  fi

  local auth_hdr=()
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    auth_hdr=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi

  local response
  if ! response="$(curl -fsSL --retry 3 --retry-delay 1 --connect-timeout 15 \
      -H "Accept: application/vnd.github+json" \
      -H "User-Agent: ${BIN_NAME}-installer" \
      "${auth_hdr[@]}" \
      "${url}")"; then
    error "Failed to reach GitHub API:"
    error "  ${url}"
    exit 1
  fi
  printf '%s\n' "${response}"
}

extract_tag_name() {
  grep -m1 -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' \
    | sed -E 's/.*"([^"]+)"$/\1/'
}

extract_exact_asset_url() {
  local filename="$1"
  local escaped="${filename//./\\.}"
  grep -oE "\"browser_download_url\"[[:space:]]*:[[:space:]]*\"https://[^\"]*/${escaped}\"" \
    | head -n1 \
    | sed -E 's/.*"([^"]+)"$/\1/'
}

installed_version() {
  if [[ -x "${INSTALL_PATH}" ]]; then
    local out
    out="$("${INSTALL_PATH}" --version 2>/dev/null || true)"
    if [[ -n "${out}" ]]; then
      printf '%s\n' "${out}"
      return
    fi
  fi
  if [[ -f "${VERSION_FILE}" ]]; then
    cat "${VERSION_FILE}"
    return
  fi
  echo "unknown"
}

do_install() {
  local requested_tag="${1:-latest}"
  local force="${2:-false}"

  check_dependencies

  local asset
  asset="$(detect_asset)"
  if [[ "${asset}" == "unsupported" ]]; then
    error "Unsupported OS/arch: $(uname -s)/$(uname -m)"
    exit 1
  fi

  info "Platform : ${PLATFORM} ($(uname -m))"
  info "Asset    : ${asset}"
  info "Release  : ${requested_tag}"

  local release_json tag_name
  release_json="$(fetch_release_json "${requested_tag}")"
  tag_name="$(printf '%s\n' "${release_json}" | extract_tag_name || true)"
  if [[ -z "${tag_name}" ]]; then
    error "Could not resolve tag '${requested_tag}'."
    exit 1
  fi

  if [[ "${force}" != "true" ]] && [[ -x "${INSTALL_PATH}" ]] && [[ -f "${VERSION_FILE}" ]]; then
    local cur_tag
    cur_tag="$(cat "${VERSION_FILE}")"
    if [[ "${cur_tag}" == "${tag_name}" ]]; then
      success "${BIN_NAME} ${tag_name} already installed."
      return 0
    fi
  fi

  local asset_url checksum_url
  asset_url="$(printf '%s\n' "${release_json}" | extract_exact_asset_url "${asset}" || true)"
  checksum_url="$(printf '%s\n' "${release_json}" | extract_exact_asset_url "${asset}.sha256" || true)"

  if [[ -z "${asset_url}" ]]; then
    error "Asset not found in ${tag_name}:"
    error "  ${asset}"
    exit 1
  fi

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/${BIN_NAME}-install.XXXXXX")"
  local archive_path="${TMP_DIR}/${asset}"

  info "Downloading ${tag_name}..."
  curl -fL --retry 3 --retry-delay 1 --progress-bar -o "${archive_path}" "${asset_url}"

  if [[ -n "${checksum_url}" ]]; then
    info "Verifying SHA-256..."
    local expected_sum actual_sum
    expected_sum="$(curl -fsSL --retry 3 "${checksum_url}" | awk '{print tolower($1)}')"
    actual_sum="$(compute_sha256 "${archive_path}")"
    if [[ -z "${expected_sum}" || "${expected_sum}" != "${actual_sum}" ]]; then
      error "SHA-256 mismatch!"
      error "  expect: ${expected_sum:-<empty>}"
      error "  actual: ${actual_sum}"
      exit 1
    fi
    success "SHA-256 verified."
  else
    warn "No .sha256 asset found; skipping check."
  fi

  info "Extracting..."
  tar -xzf "${archive_path}" -C "${TMP_DIR}"

  local binary_path=""
  if [[ -f "${TMP_DIR}/${BIN_NAME}" ]]; then
    binary_path="${TMP_DIR}/${BIN_NAME}"
  elif [[ -f "${TMP_DIR}/lib${BIN_NAME}.so" ]]; then
    binary_path="${TMP_DIR}/lib${BIN_NAME}.so"
  else
    binary_path="$(find "${TMP_DIR}" -maxdepth 3 -type f \
      \( -name "${BIN_NAME}" -o -name "lib${BIN_NAME}.so" \) \
      | head -n1 || true)"
  fi

  if [[ -z "${binary_path}" || ! -f "${binary_path}" ]]; then
    error "Binary '${BIN_NAME}' not found in archive."
    exit 1
  fi

  mkdir -p "${INSTALL_DIR}" "${META_DIR}"

  # Atomic replace so an already-running binary is not truncated
  local staged="${INSTALL_DIR}/.${BIN_NAME}.tmp.$$"
  cp -f "${binary_path}" "${staged}"
  chmod 0755 "${staged}"
  mv -f "${staged}" "${INSTALL_PATH}"

  if ! "${INSTALL_PATH}" --help >/dev/null 2>&1; then
    warn "Installed, but '--help' returned non-zero."
  fi

  printf '%s\n' "${tag_name}" > "${VERSION_FILE}"
  success "Installed ${BIN_NAME} ${tag_name}"
  info "Path     : ${INSTALL_PATH}"
  info "Defaults : HTTP 127.0.0.1:8085"
  info "           SOCKS5 127.0.0.1:8086"

  if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
    warn "${INSTALL_DIR} is not in PATH."
    warn "Add: export PATH=\"${INSTALL_DIR}:\$PATH\""
  fi
  if is_termux; then
    info "Termux tip: run 'termux-wake-lock' first."
  fi
}

do_update() {
  if [[ ! -x "${INSTALL_PATH}" ]]; then
    warn "Not installed yet; installing latest..."
    do_install "latest" "false"
    return
  fi
  info "Current  : $(installed_version)"
  do_install "latest" "false"
}

do_uninstall() {
  if [[ -f "${INSTALL_PATH}" ]] || [[ -f "${VERSION_FILE}" ]]; then
    rm -f "${INSTALL_PATH}" "${VERSION_FILE}"
    success "${BIN_NAME} removed."
    info "TOML identity files were kept untouched."
  else
    warn "Not installed at ${INSTALL_PATH}."
  fi
}

do_status() {
  if [[ -x "${INSTALL_PATH}" ]]; then
    success "Installed : ${INSTALL_PATH}"
    info "Version   : $(installed_version)"
    info "Platform  : ${PLATFORM}"
  else
    warn "Not installed (${INSTALL_PATH})."
  fi
}

show_usage() {
  cat <<EOF
Usage: $0 [command] [tag]

Commands:
  install [tag]    Install latest or tagged release
  reinstall [tag]  Force reinstall release
  update           Update to latest release
  uninstall        Remove installed binary
  status           Show installation status
  help             Show this usage message

Environment:
  GITHUB_TOKEN     Optional token for API limits
  NO_COLOR         Disable ANSI colors
EOF
}

show_menu() {
  echo ""
  echo -e "${BOLD}${GREEN}================================================${RESET}"
  echo -e "${BOLD}  warpmux Installer (${PLATFORM})${RESET}"
  echo -e "${BOLD}${GREEN}================================================${RESET}"
  do_status
  echo "------------------------------------------------"
  echo "  [1] Install / Update (latest)"
  echo "  [2] Force Reinstall (latest)"
  echo "  [3] Install Specific Tag"
  echo "  [4] Check Status"
  echo "  [5] Uninstall"
  echo "  [0] Exit"
  echo "------------------------------------------------"
  printf "Select [0-5]: "
  read -r choice
  case "${choice}" in
    1) do_install "latest" "false" ;;
    2) do_install "latest" "true" ;;
    3)
      printf "Release tag (e.g. v1.0.0): "
      read -r custom_tag
      [[ -z "${custom_tag}" ]] && { error "Tag cannot be empty."; exit 1; }
      do_install "${custom_tag}" "false"
      ;;
    4) do_status ;;
    5) do_uninstall ;;
    0|q|exit) exit 0 ;;
    *) error "Invalid option."; exit 1 ;;
  esac
}

main() {
  resolve_paths
  local cmd="${1:-}"
  case "${cmd}" in
    install)        do_install "${2:-latest}" "false" ;;
    reinstall)      do_install "${2:-latest}" "true" ;;
    update)         do_update ;;
    uninstall)      do_uninstall ;;
    status)         do_status ;;
    -h|--help|help) show_usage ;;
    "")             show_menu ;;
    *)
      error "Unknown command: ${cmd}"
      show_usage
      exit 1
      ;;
  esac
}

main "$@"
