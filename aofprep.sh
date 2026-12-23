#!/usr/bin/env bash
#
# aofprep.sh
#
# One-shot, non-interactive, idempotent bootstrap for an ephemeral Debian/Ubuntu
# x86_64 scan VM. It:
#   1. Prepares the system (apt, Go, pipx, PostgreSQL, Node/npm)
#   2. Installs the full security toolchain (apt + pipx + Go + ProjectDiscovery)
#   3. Installs wordlists (SecLists, rockyou, dirb)
#   4. Downloads, configures and starts ARTeX (https://github.com/baarai/artex)
#      with the crtvrffnrt/skills overlay, admin password, launcher + systemd
#      unit, and leaves ARTeX running in the background when the script exits.
#
# Usage:
#   sudo ./aofprep.sh -pass 'PASSWORD' [OPTIONS]
#
# Required:
#   -pass, --password PASSWORD   admin password for the ARTEX account (>=12 chars)
#
# Options:
#   -i, --interface ADDR|IFACE   bind address/interface (default 127.0.0.1;
#                                "0.0.0.0" = all interfaces / public)
#   -p, --port PORT              HTTP listen port (default 8787)
#   --check-only                 report missing pieces, install nothing
#   -h, --help                   show help
#
# Env:
#   ARTEX_LLM_API_KEY / ARTEX_LLM_BASE_URL   optional OpenAI-compatible creds
#   ARTEX_PG_PORT / ARTEX_PG_DB / ARTEX_PG_USER  PostgreSQL overrides
#   SKIP_METASPLOIT=1 / SKIP_NUCLEI_TEMPLATES=1    shrink the install
#
# Security notes:
#   * ARTeX runs as ROOT with the execution sandbox DISABLED (exec-uid/gid -1,
#     dev-insecure-no-isolation), as in the reference deployment.
#   * The admin password is stored as a bcrypt hash in PostgreSQL via the
#     repo's reset-password.sh; it is never logged and never placed in argv.

set -Eeuo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
ARTEX_DIR="/root/Tools/ARTEX"
SKILL_DIR="/opt/artex/skills"
IFACE="${IFACE:-127.0.0.1}"
ARTEX_PORT="${ARTEX_PORT:-8787}"
ARTEX_PROXY="${ARTEX_PROXY:-127.0.0.1:8788}"
ARTEX_PG_PORT="${ARTEX_PG_PORT:-5432}"
ARTEX_PG_DB="${ARTEX_PG_DB:-artex}"
ARTEX_PG_USER="${ARTEX_PG_USER:-artex}"
ARTEX_REPO="https://github.com/baarai/artex"
SKILLS_REPO="https://github.com/crtvrffnrt/skills"

CHECK_ONLY=0
ARTEX_ADMIN_PASSWORD=""
ADDR_HOST=""
CHECK_HOST="127.0.0.1"
ARTEX_ADDR=""
LOG_FILE="/var/log/artex-install.log"
RUN_LOG="/var/log/artex.log"

SKIP_METASPLOIT="${SKIP_METASPLOIT:-0}"
SKIP_NUCLEI_TEMPLATES="${SKIP_NUCLEI_TEMPLATES:-0}"

TMPDIRS=()
TODO_ITEMS=()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log()  { printf '\033[1;34m[aof]\033[0m  %s\n' "$*"; }
ok()   { printf '\033[1;32m[ ok ]\033[0m  %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m  %s\n' "$*" >&2; }
fail() { printf '\033[1;31m[ err]\033[0m  %s\n' "$*" >&2; }

trap 'fail "command failed (line $LINENO): $BASH_COMMAND"' ERR

have() { command -v "$1" >/dev/null 2>&1; }
todo() { TODO_ITEMS+=("$*"); }

cleanup() {
  local d
  for d in "${TMPDIRS[@]:-}"; do
    [[ -n "$d" && "$d" == /tmp/* ]] && rm -rf -- "$d" 2>/dev/null || true
  done
}
trap cleanup EXIT

help() {
  cat <<'HELP'
aofprep.sh - prepare a scan VM, install the toolchain, and start ARTeX

USAGE
  sudo ./aofprep.sh -pass 'PASSWORD' [OPTIONS]

REQUIRED
  -pass, --password PASSWORD
      Admin password for the ARTEX account (username "ARTEX"). Minimum 12
      characters. Single-quote it if it contains special characters. It is
      stored as a bcrypt hash in PostgreSQL and never logged.

OPTIONS
  -i, --interface ADDR|IFACE
      Address or interface ARTeX binds to: an IPv4 literal ("127.0.0.1",
      "0.0.0.0") or an interface name ("eth0").
        default: 127.0.0.1 (loopback only)
        "0.0.0.0" = every interface / public-facing
  -p, --port PORT
      HTTP listen port. default: 8787
  --check-only
      Report what is missing/installed and exit without changing anything.
  -h, --help
      Show this help and exit.

ENVIRONMENT
  ARTEX_LLM_API_KEY / ARTEX_LLM_BASE_URL
      Optional OpenAI-compatible credentials for the LLM profiles (left open
      when unset; a MANUAL TODO is printed).
  ARTEX_PG_PORT / ARTEX_PG_DB / ARTEX_PG_USER
      PostgreSQL overrides (default 5432 / artex / artex).
  SKIP_METASPLOIT=1 / SKIP_NUCLEI_TEMPLATES=1
      Skip the largest optional downloads.

EXAMPLES
  sudo ./aofprep.sh -pass='S3cret!Passw0rd'
  sudo ./aofprep.sh -pass 'x' -i 0.0.0.0 -p 8787
  sudo ./aofprep.sh --password='x' --interface eth0 --port 8080
  ./aofprep.sh --check-only

WARNING
  ARTeX runs agents as ROOT with the execution sandbox DISABLED. Binding to
  "0.0.0.0" exposes the panel on every interface - use a firewall and/or SSH
  port-forwarding unless you know what you are doing.
HELP
}

resolve_interface() {
  local spec="$1" ip
  if [[ "$spec" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    echo "$spec"
    return 0
  fi
  if ! have ip; then
    fail "interface '$spec' needs the 'ip' command (install iproute2)"
    return 1
  fi
  ip="$(ip -4 -o addr show dev "$spec" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
  if [[ -z "$ip" ]]; then
    fail "no IPv4 address found on interface '$spec'"
    return 1
  fi
  echo "$ip"
}

# ---------------------------------------------------------------------------
# CLI parsing
# ---------------------------------------------------------------------------
if [[ $# -eq 0 ]]; then
  help
  exit 1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) help; exit 0 ;;
    --check-only) CHECK_ONLY=1 ;;
    --password=*) ARTEX_ADMIN_PASSWORD="${1#*=}" ;;
    -pass=*)      ARTEX_ADMIN_PASSWORD="${1#*=}" ;;
    --password|-pass)
      ARTEX_ADMIN_PASSWORD="${2:-}"; shift ;;
    --interface=*) IFACE="${1#*=}" ;;
    -i=*)          IFACE="${1#*=}" ;;
    --interface|-i)
      IFACE="${2:-}"; shift ;;
    --port=*) ARTEX_PORT="${1#*=}" ;;
    -p=*)      ARTEX_PORT="${1#*=}" ;;
    --port|-p)
      ARTEX_PORT="${2:-}"; shift ;;
    *)
      warn "unknown argument: $1"
      help
      exit 1 ;;
  esac
  shift
done

export DEBIAN_FRONTEND=noninteractive
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

case "$(uname -m)" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) fail "unsupported architecture: $(uname -m)"; exit 1 ;;
esac

if [[ "$CHECK_ONLY" -ne 1 ]]; then
  if [[ $EUID -ne 0 ]]; then
    fail "this script must run as root (use sudo)"
    exit 1
  fi

  if [[ -z "$ARTEX_ADMIN_PASSWORD" ]]; then
    fail "missing required argument: -pass/--password"
    echo
    help
    exit 1
  fi

  if [[ ! "$ARTEX_PORT" =~ ^[0-9]+$ ]] || (( ARTEX_PORT < 1 || ARTEX_PORT > 65535 )); then
    fail "invalid port: $ARTEX_PORT (must be 1-65535)"
    exit 1
  fi

  password_chars="$(printf '%s' "$ARTEX_ADMIN_PASSWORD" | LC_ALL=C tr -d '\200-\277' | wc -c)"
  if (( password_chars < 12 )); then
    fail "password must be at least 12 characters (got $password_chars)"
    exit 1
  fi

  ADDR_HOST="$(resolve_interface "$IFACE")" || exit 1
  ARTEX_ADDR="${ADDR_HOST}:${ARTEX_PORT}"
  CHECK_HOST="$ADDR_HOST"
  if [[ "$ADDR_HOST" == "0.0.0.0" || "$ADDR_HOST" == "::" ]]; then
    CHECK_HOST="127.0.0.1"
  fi
fi

_apt_updated=0
apt_refresh() {
  if [[ $_apt_updated -eq 0 ]]; then
    apt-get update -y
    _apt_updated=1
  fi
}

apt_install() {
  apt_refresh
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

apt_try() {
  local pkg="$1"
  if dpkg -s "$pkg" >/dev/null 2>&1; then
    ok "present: $pkg"
    return 0
  fi
  if apt_install "$pkg" >/dev/null 2>&1; then
    ok "installed (apt): $pkg"
    return 0
  fi
  warn "apt has no package '$pkg'"
  return 1
}

fetch() { curl --retry 3 --retry-delay 2 -fsSL "$@"; }

tmpdir() {
  local d
  d="$(mktemp -d /tmp/aof.XXXXXX)"
  TMPDIRS+=("$d")
  echo "$d"
}

# ---------------------------------------------------------------------------
# System prep + Go
# ---------------------------------------------------------------------------
preflight() {
  log "preflight"
  mkdir -p "$ARTEX_DIR" "$SKILL_DIR" /usr/share/wordlists
  apt_install \
    git curl ca-certificates unzip jq wget xz-utils build-essential \
    python3 python3-pip python3-venv nodejs npm rsync iproute2 \
    postgresql postgresql-client hashcat nmap ffuf gobuster feroxbuster dirb
  ok "preflight packages installed"
}

install_go() {
  if have go; then
    log "Go already present: $(go version 2>/dev/null | awk '{print $3}')"
    return 0
  fi
  local go_json go_ver go_tar
  go_json="$(fetch 'https://go.dev/dl/?mode=json')" || { fail "cannot reach go.dev"; exit 1; }
  go_ver="$(printf '%s' "$go_json" | jq -r '.[0].version')"
  go_tar="${go_ver}.linux-amd64.tar.gz"
  log "installing ${go_ver}"
  fetch "https://go.dev/dl/${go_tar}" -o "/tmp/${go_tar}"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "/tmp/${go_tar}"
  rm -f "/tmp/${go_tar}"
}

ensure_go_env() {
  install_go
  local goroot_bin gopath_dir
  goroot_bin="$(go env GOROOT)/bin"
  gopath_dir="$(go env GOPATH)"
  export PATH="${goroot_bin}:${PATH}"
  export GOPATH="${gopath_dir}"
  export GOBIN="/usr/local/bin"
}

go_tool() {
  local bin="$1" pkg="$2"
  if have "$bin"; then
    ok "present: $bin"
    return 0
  fi
  log "building Go tool: $bin"
  if GOBIN="/usr/local/bin" go install "$pkg"@latest; then
    ok "installed (go): $bin"
  else
    warn "go install failed for $bin ($pkg)"
  fi
}

install_with_fallback() {
  local bin="$1" pkg="$2"; shift 2
  if have "$bin"; then
    ok "present: $bin"
    return 0
  fi
  if apt_install "$pkg" >/dev/null 2>&1; then
    ok "installed (apt): $pkg"
    return 0
  fi
  warn "apt has no '$pkg'; using fallback"
  "$@"
}

# ---------------------------------------------------------------------------
# Toolchain: apt
# ---------------------------------------------------------------------------
install_apt_tools() {
  log "installing security tools from apt"
  apt_install \
    ca-certificates gnupg apt-transport-https lsb-release \
    python3 python3-pip python3-venv pipx \
    coreutils grep sed gawk findutils procps debianutils \
    file binutils vim-common xxd unzip xz-utils \
    iputils-ping openssh-client openssl \
    python3-dev libffi-dev libssl-dev libkrb5-dev \
    nmap masscan dirb sqlmap hydra john hashcat \
    whatweb nikto ffuf gobuster feroxbuster \
    dnsutils ldap-utils smbclient snmp onesixtyone tftp-hpa ftp \
    rsync tcpdump tshark apktool binwalk netcat-openbsd ncat socat \
    default-jre-headless

  install_with_fallback enum4linux enum4linux git_clone_enum4linux
  install_with_fallback testssl    testssl.sh  git_clone_testssl
  install_with_fallback wpscan     wpscan      gem_install_wpscan
  install_with_fallback xsser      xsser       git_clone_xsser
  install_with_fallback commix     commix      git_clone_commix
}

git_clone_enum4linux() {
  rm -rf /opt/enum4linux /opt/enum4linux-ng
  git clone --depth 1 https://github.com/portcullislabs/enum4linux /opt/enum4linux >/dev/null 2>&1
  git clone --depth 1 https://github.com/cddmp/enum4linux-ng /opt/enum4linux-ng >/dev/null 2>&1
  chmod +x /opt/enum4linux/enum4linux.pl /opt/enum4linux-ng/enum4linux-ng.py 2>/dev/null || true
  ln -sf /opt/enum4linux/enum4linux.pl /usr/local/bin/enum4linux
  ln -sf /opt/enum4linux-ng/enum4linux-ng.py /usr/local/bin/enum4linux-ng
}

git_clone_testssl() {
  rm -rf /opt/testssl.sh
  git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh >/dev/null 2>&1
  ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl
}

gem_install_wpscan() {
  apt_install ruby ruby-dev libcurl4-openssl-dev libxml2-dev libxslt1-dev pkg-config
  gem install wpscan --no-document
}

git_clone_xsser() {
  rm -rf /opt/xsser
  git clone --depth 1 https://github.com/epsylon/xsser.git /opt/xsser >/dev/null 2>&1
  printf '#!/usr/bin/env bash\nexec python3 /opt/xsser/xsser.py "$@"\n' > /usr/local/bin/xsser
  chmod +x /usr/local/bin/xsser
}

git_clone_commix() {
  rm -rf /opt/commix
  git clone --depth 1 https://github.com/commixproject/commix.git /opt/commix >/dev/null 2>&1
  ln -sf /opt/commix/commix.py /usr/local/bin/commix
}

# ---------------------------------------------------------------------------
# Toolchain: pipx
# ---------------------------------------------------------------------------
ensure_pipx() {
  if ! have pipx; then apt_install pipx; fi
  export PIPX_HOME="${PIPX_HOME:-${HOME}/.local/share/pipx}"
  export PIPX_BIN_DIR="${PIPX_BIN_DIR:-${HOME}/.local/bin}"
  mkdir -p "$PIPX_BIN_DIR"
  export PATH="${PIPX_BIN_DIR}:${PATH}"
}

pipx_tool() {
  local bin="$1" spec="$2"
  if have "$bin"; then
    ok "present: $bin"
    return 0
  fi
  log "pipx install: $spec"
  if timeout 1200 pipx install --force "$spec"; then
    ok "installed (pipx): $bin"
  else
    warn "pipx install failed for $bin ($spec)"
  fi
}

install_responder() {
  if have Responder.py; then
    ok "present: Responder.py"
    return 0
  fi
  log "installing Responder from source (lgandx/Responder)"
  rm -rf /opt/Responder
  git clone --depth 1 https://github.com/lgandx/Responder.git /opt/Responder >/dev/null 2>&1
  ln -sf /opt/Responder/Responder.py /usr/local/bin/Responder.py
  ln -sf /opt/Responder/Responder.py /usr/local/bin/responder
}

install_pipx_tools() {
  log "installing Python security tools via pipx"
  ensure_pipx
  if have psexec.py && have secretsdump.py; then
    ok "present: impacket (psexec.py, secretsdump.py, ...)"
  else
    pipx_tool psexec.py impacket
  fi
  pipx_tool netexec           "git+https://github.com/Pennyw0rth/NetExec"
  pipx_tool nxc               "git+https://github.com/Pennyw0rth/NetExec"
  pipx_tool bloodhound-python bloodhound
  pipx_tool dnsrecon          dnsrecon
  pipx_tool smbmap            smbmap
  pipx_tool arjun             arjun
  pipx_tool wafw00f           wafw00f
  pipx_tool dirsearch         dirsearch
  pipx_tool ghauri            "git+https://github.com/r0oth3x49/ghauri.git"
  pipx_tool paramspider       "git+https://github.com/devanshbatham/paramspider.git"
  install_responder
  log "note: crackmapexec is deprecated; netexec/nxc is installed as its successor"
}

# ---------------------------------------------------------------------------
# Toolchain: Go + ProjectDiscovery
# ---------------------------------------------------------------------------
install_go_tools() {
  log "installing standalone Go tools"
  ensure_go_env
  go_tool pdtm        github.com/projectdiscovery/pdtm/cmd/pdtm
  go_tool gau         github.com/lc/gau/v2/cmd/gau
  go_tool waybackurls github.com/tomnomnom/waybackurls
  go_tool dalfox      github.com/hahwul/dalfox/v2
  go_tool vulnx       github.com/projectdiscovery/vulnx/v2/cmd/vulnx

  if ! have kr; then
    log "building kiterunner (kr)"
    if GOBIN="/usr/local/bin" go install github.com/assetnote/kiterunner/cmd/kiterunner@latest; then
      ln -sf /usr/local/bin/kiterunner /usr/local/bin/kr
      ok "installed (go): kr"
    else
      warn "kiterunner build failed"
    fi
  else
    ok "present: kr"
  fi

  if ! have amass; then
    if apt_install amass >/dev/null 2>&1; then
      ok "installed (apt): amass"
    elif GOBIN="/usr/local/bin" go install github.com/owasp-amass/amass/v4/...@latest; then
      ok "installed (go): amass"
    else
      warn "amass install failed"
    fi
  else
    ok "present: amass"
  fi
}

install_pdtm_suite() {
  log "installing ProjectDiscovery suite via pdtm"
  ensure_go_env
  if ! have pdtm; then
    GOBIN="/usr/local/bin" go install github.com/projectdiscovery/pdtm/cmd/pdtm@latest
  fi
  export PATH="${HOME}/.pdtm/go/bin:${PATH}"
  if pdtm -ia; then
    ok "ProjectDiscovery tools installed"
  else
    warn "pdtm -ia reported an error (some tools may still be present)"
  fi

  mkdir -p /usr/share/wordlists/kiterunner
  local wl
  for wl in routes-small routes-large; do
    [[ "$wl" == "routes-large" && "${KITERUNNER_LARGE_WORDLISTS:-0}" != "1" ]] && continue
    [[ -f "/usr/share/wordlists/kiterunner/${wl}.kite" ]] && { ok "present: kiterunner $wl"; continue; }
    if fetch "https://wordlists-cdn.assetnote.io/data/kiterunner/${wl}.kite.tar.gz" -o "/tmp/${wl}.kite.tar.gz"; then
      tar -xzf "/tmp/${wl}.kite.tar.gz" -C /usr/share/wordlists/kiterunner
      rm -f "/tmp/${wl}.kite.tar.gz"
      ok "kiterunner wordlist: $wl"
    else
      warn "kiterunner wordlist download failed: $wl"
    fi
  done

  if [[ "$SKIP_NUCLEI_TEMPLATES" != "1" ]] && have nuclei; then
    log "updating nuclei templates"
    if timeout 1200 nuclei -ut; then
      ok "nuclei templates updated"
    else
      warn "nuclei template update failed"
    fi
  fi
}

install_metasploit() {
  if have msfconsole; then
    ok "present: msfconsole"
    return 0
  fi
  if [[ "$SKIP_METASPLOIT" == "1" ]]; then
    warn "SKIP_METASPLOIT=1 - skipping Metasploit"
    return 0
  fi
  log "installing Metasploit Framework (omnibus)"
  fetch https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall
  chmod 755 /tmp/msfinstall
  /tmp/msfinstall
  rm -f /tmp/msfinstall
}

install_searchsploit() {
  if have searchsploit; then
    ok "present: searchsploit"
    return 0
  fi
  if apt_install exploitdb >/dev/null 2>&1; then
    ok "installed (apt): exploitdb"
    return 0
  fi
  rm -rf /opt/exploitdb
  git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb >/dev/null 2>&1
  ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit
}

link_bins() {
  local dir name real
  for dir in "$@"; do
    [[ -d "$dir" ]] || continue
    for bin in "$dir"/*; do
      [[ -e "$bin" ]] || continue
      name="$(basename "$bin")"
      real="$(readlink -f "$bin" 2>/dev/null || echo "$bin")"
      [[ -e "$real" ]] || continue
      [[ -e "/usr/local/bin/${name}" ]] && continue
      ln -sf "$real" "/usr/local/bin/${name}"
    done
  done
}

write_path_env() {
  cat > /etc/profile.d/aof-tools.sh <<'EOF'
export PATH="/usr/local/bin:/usr/local/go/bin:${HOME}/go/bin:${HOME}/.pdtm/go/bin:${HOME}/.local/bin:${PATH}"
EOF
  local rc marker='# aofprep.sh tool paths'
  for rc in "${HOME}/.zshrc" "${HOME}/.bashrc"; do
    touch "$rc"
    if ! grep -qF "$marker" "$rc"; then
      {
        echo "$marker"
        # shellcheck disable=SC2016  # ${PATH} expands at source time, not here
        echo 'export PATH="/usr/local/bin:/usr/local/go/bin:${HOME}/go/bin:${HOME}/.pdtm/go/bin:${HOME}/.local/bin:${PATH}"'
        echo
      } >> "$rc"
    fi
  done
}

# ---------------------------------------------------------------------------
# Wordlists
# ---------------------------------------------------------------------------
install_wordlists() {
  log "wordlists (seclists + rockyou + dirb)"
  apt_try wordlists || true
  if [[ ! -d /usr/share/seclists/.git ]]; then
    if [[ -d /usr/share/seclists ]]; then
      warn "/usr/share/seclists exists but is incomplete"
      todo "install seclists (git clone https://github.com/danielmiessler/SecLists.git)"
    elif git clone --depth 1 https://github.com/danielmiessler/SecLists.git /usr/share/seclists >/dev/null 2>&1; then
      ok "seclists installed at /usr/share/seclists"
    else
      warn "seclists clone failed"
      todo "install seclists manually"
    fi
  else
    ok "present: /usr/share/seclists"
  fi

  if [[ ! -f /usr/share/wordlists/rockyou.txt ]]; then
    local rockyou_src=""
    [[ -f /usr/share/wordlists/rockyou.txt.gz ]] && rockyou_src="/usr/share/wordlists/rockyou.txt.gz"
    [[ -z "$rockyou_src" && -f /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz ]] \
      && rockyou_src="/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz"
    if [[ -n "$rockyou_src" ]]; then
      if [[ "$rockyou_src" == *.gz ]]; then
        gzip -dc "$rockyou_src" > /usr/share/wordlists/rockyou.txt
      else
        tar -xOzf "$rockyou_src" > /usr/share/wordlists/rockyou.txt
      fi
      ok "rockyou installed"
    else
      todo "install rockyou.txt to /usr/share/wordlists/rockyou.txt"
    fi
  else
    ok "present: /usr/share/wordlists/rockyou.txt"
  fi
  if [[ -d /usr/share/dirb/wordlists ]]; then ok "present: dirb wordlists"; else todo "dirb wordlists missing"; fi
}

# ---------------------------------------------------------------------------
# PostgreSQL
# ---------------------------------------------------------------------------
ensure_postgres() {
  log "ensuring PostgreSQL is installed and running"
  if ! have psql || ! have pg_isready; then
    apt_install postgresql postgresql-client
  fi
  if have systemctl; then
    systemctl enable --now postgresql >/dev/null 2>&1 || true
    systemctl start postgresql >/dev/null 2>&1 || true
  elif have service; then
    service postgresql start >/dev/null 2>&1 || true
  fi
  if ! pg_isready -h 127.0.0.1 -p "$ARTEX_PG_PORT" >/dev/null 2>&1; then
    local pg_ver pg_cluster
    read -r pg_ver pg_cluster < <(pg_lsclusters -h 2>/dev/null | awk 'NR==2{print $1, $2}')
    if [[ -n "$pg_ver" ]]; then
      pg_ctlcluster "$pg_ver" "$pg_cluster" start 2>/dev/null || true
    fi
  fi
  local i=0
  until pg_isready -h 127.0.0.1 -p "$ARTEX_PG_PORT" >/dev/null 2>&1; do
    i=$((i + 1))
    (( i <= 30 )) || { fail "PostgreSQL did not become ready"; exit 1; }
    sleep 2
  done
  ok "PostgreSQL ready on 127.0.0.1:$ARTEX_PG_PORT"
}

ensure_db() {
  log "ensuring role/database $ARTEX_PG_USER/$ARTEX_PG_DB"
  local pgpass
  pgpass="$(openssl rand -hex 16)"
  runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='$ARTEX_PG_USER'" | grep -q 1 \
    || runuser -u postgres -- psql -c "CREATE ROLE $ARTEX_PG_USER LOGIN PASSWORD '$pgpass' CREATEDB"
  runuser -u postgres -- psql -c "ALTER ROLE $ARTEX_PG_USER WITH LOGIN PASSWORD '$pgpass' CREATEDB" >/dev/null
  runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname='$ARTEX_PG_DB'" | grep -q 1 \
    || runuser -u postgres -- createdb -O "$ARTEX_PG_USER" "$ARTEX_PG_DB"
  runuser -u postgres -- psql -d "$ARTEX_PG_DB" -c "CREATE EXTENSION IF NOT EXISTS pgcrypto;" >/dev/null
  ARTEX_PG_PASS="$pgpass"
  ok "database ready ($ARTEX_PG_DB)"
}

# ---------------------------------------------------------------------------
# ARTeX
# ---------------------------------------------------------------------------
install_artex() {
  log "installing ARTeX from $ARTEX_REPO"
  local src
  src="$(tmpdir)/artex-src"
  if ! git clone --depth 1 "$ARTEX_REPO" "$src" >/dev/null 2>&1; then
    fail "cannot clone $ARTEX_REPO"
    exit 1
  fi
  ARTeX_SRC="$src"

  if ! install_release_binary; then
    warn "release binary unavailable; building from source"
    build_from_source "$src"
  fi

  local f
  for f in reset-password.sh start.sh config.example.json; do
    [[ -f "$src/$f" ]] && cp -a "$src/$f" "$ARTEX_DIR/$f"
  done
  chmod +x "$ARTEX_DIR"/reset-password.sh "$ARTEX_DIR"/start.sh 2>/dev/null || true

  if "$ARTEX_DIR/artex" --version >/tmp/artex-version.out 2>&1; then
    tee -a "$LOG_FILE" < /tmp/artex-version.out
  else
    warn "no --version flag; version appears in the startup banner"
  fi
}

install_release_binary() {
  local api ver asset url d sums
  api="$(fetch "https://api.github.com/repos/baarai/artex/releases/latest" 2>/dev/null || true)"
  [[ -n "$api" ]] || return 1
  ver="$(printf '%s' "$api" | jq -r '.tag_name // empty' 2>/dev/null)"
  [[ -n "$ver" && "$ver" != "null" ]] || return 1
  d="$(tmpdir)/rel"
  mkdir -p "$d"
  asset="$(printf '%s' "$api" | jq -r --arg p "artex-${ver#v}-linux-${ARCH}.zip" '.assets[].name | select(test($p;"i"))' 2>/dev/null | head -1)"
  [[ -n "$asset" ]] || return 1
  url="$(printf '%s' "$api" | jq -r --arg a "$asset" '.assets[] | select(.name==$a) | .browser_download_url' 2>/dev/null)"
  [[ -n "$url" && "$url" != "null" ]] || return 1
  log "downloading release asset: $asset"
  fetch "$url" -o "$d/$asset"
  sums="https://github.com/baarai/artex/releases/download/${ver}/SHA256SUMS"
  if fetch "$sums" -o "$d/SHA256SUMS" 2>/dev/null; then
    if ! (cd "$d" && grep -F "$asset" SHA256SUMS | sha256sum -c --quiet); then
      warn "checksum verification failed for $asset; building from source"
      return 1
    fi
    ok "checksum verified for $asset"
  else
    warn "no SHA256SUMS for $ver; skipping checksum verification"
  fi
  unzip -o "$d/$asset" -d "$d/unz" >/dev/null
  local bin
  bin="$(find "$d/unz" -type f -name artex | head -1)"
  [[ -n "$bin" ]] || bin="$(find "$d/unz" -type f -perm /111 -name 'artex*' | head -1)"
  [[ -n "$bin" ]] || return 1
  install -m 0755 "$bin" "$ARTEX_DIR/artex"
  ok "installed ARTeX release $ver"
}

build_from_source() {
  local src="$1" ldflags
  ldflags="-X main.version=$(git -C "$src" describe --tags --always 2>/dev/null || echo dev)"
  if have npm && command -v go >/dev/null 2>&1; then
    ( cd "$src/web" && npm ci --ignore-scripts && npm run build:static ) >/dev/null 2>&1 \
      && mkdir -p "$src/server/webui" && cp -a "$src/web/out" "$src/server/webui/dist"
    ( cd "$src" && CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "$ldflags" -o "$ARTEX_DIR/artex" ./cmd/artex )
    ok "built ARTeX with embedded UI"
  else
    warn "npm missing: building backend binary WITHOUT the embedded UI"
    ( cd "$src" && CGO_ENABLED=0 go build -ldflags "$ldflags" -o "$ARTEX_DIR/artex" ./cmd/artex )
    todo "frontend was not embedded (npm unavailable)"
  fi
}

write_config() {
  log "writing $ARTEX_DIR/config.json"
  jq -n \
    --arg host "127.0.0.1" \
    --argjson port "$ARTEX_PG_PORT" \
    --arg user "$ARTEX_PG_USER" \
    --arg pass "$ARTEX_PG_PASS" \
    --arg db "$ARTEX_PG_DB" \
    --arg ssl "disable" \
    --arg skill "$SKILL_DIR" \
    '{database:{host:$host,port:$port,user:$user,password:$pass,dbname:$db,sslmode:$ssl},skill_dir:$skill}' \
    > "$ARTEX_DIR/config.json"
  chmod 600 "$ARTEX_DIR/config.json"
  cat > "$ARTEX_DIR/.env" <<EOF
ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:8000
ARTEX_LLM_BASE_URL=${ARTEX_LLM_BASE_URL:-}
ARTEX_LLM_API_KEY=${ARTEX_LLM_API_KEY:-}
EOF
  chmod 600 "$ARTEX_DIR/.env"
  ok "config.json written (0600)"
}

install_skills() {
  log "installing skills"
  [[ -d "$ARTeX_SRC/skills" ]] && cp -a "$ARTeX_SRC/skills/." "$SKILL_DIR/"
  local s
  s="$(tmpdir)/skills"
  if git clone --depth 1 "$SKILLS_REPO" "$s" >/dev/null 2>&1; then
    local entry
    for entry in "$s"/*/; do
      [[ -f "${entry}SKILL.md" ]] || continue
      rsync -a "$entry" "$SKILL_DIR/$(basename "$entry")/"
    done
    ok "crtvrffnrt/skills overlay installed"
  else
    warn "skills repo clone failed"
    todo "clone https://github.com/crtvrffnrt/skills and copy skill dirs into $SKILL_DIR"
  fi
  mkdir -p "$ARTEX_DIR/wordlists"
  if [[ -d "$ARTeX_SRC/wordlists" ]]; then
    local f
    for f in "$ARTeX_SRC"/wordlists/*.txt; do
      [[ -f "$f" ]] && cp -a "$f" "$ARTEX_DIR/wordlists/"
    done
  fi
  local missing=0 name
  for name in api-recon nmap-fast-extensive pentest-cve-vulnerability-research-helper; do
    if [[ -f "$SKILL_DIR/$name/SKILL.md" ]]; then
      ok "skill present: $name"
    else
      fail "skill missing: $name"
      missing=$((missing + 1))
    fi
  done
  (( missing == 0 )) || { fail "missing $missing required skill(s)"; exit 1; }
}

write_templates() {
  log "writing data dirs and templates"
  mkdir -p "$ARTEX_DIR/data/tasks" "$ARTEX_DIR/data/sessions" "$ARTEX_DIR/data/noa"
  mkdir -p "$ARTEX_DIR/data/templates"
  cat > "$ARTEX_DIR/data/templates/goal.md" <<'EOF'
**Target:** <TARGET>

**Goal:** Solve this HackTheBox Machine. Find the User flag only. Stop after
finding the user flag (user.txt). Create only a short, concise report.

Scope:
- Single host only.
- Searching the web for CVE details and HackTricks references is allowed; do
  NOT search for writeups or solutions.
- Add /etc/hosts entries when needed.
- Check HTTP and HTTPS; find all reachable hosts, VHosts and paths.

Execution loop: enumerate -> analyze -> validate -> get shell -> read user.txt -> stop.

Definition of done: short report with target summary, attack path, evidence,
and the user.txt flag.
EOF
  cat > "$ARTEX_DIR/data/templates/llm-profiles.example.json" <<'EOF'
[
  {"name":"Nemotron 3.5 Lightning Local","id":"nemotron-lightning","active":false},
  {"name":"DeepSeek V4.1 Flash","id":"deepseek-flash","active":true},
  {"name":"DeepSeek v4 pro","id":"deepseek-v4-pro","active":false},
  {"name":"Qwen4 Local","id":"qwen4-35b-a3b","active":false},
  {"name":"TokenBased-Qwen4","id":"qwen4-max","active":false},
  {"name":"Nvidia Cloud Nemotron 3 Ultra","id":"nvidia/nemotron-3-ultra-550b-a55b","active":false}
]
EOF
  cat > "$ARTEX_DIR/data/templates/mcp-servers.example.json" <<'EOF'
[
  {"name":"ScopeSentry","transport":"http","enabled":false},
  {"name":"browser","transport":"stdio","enabled":false}
]
EOF
  if [[ -n "${ARTEX_LLM_API_KEY:-}" || -n "${ARTEX_LLM_BASE_URL:-}" || -n "${OPENAI_API_KEY:-}" ]]; then
    ok "LLM key/base URL detected from environment"
  else
    todo "set ARTEX_LLM_API_KEY / ARTEX_LLM_BASE_URL and configure LLM profiles in System -> LLM"
  fi
  todo "register MCP servers ScopeSentry (http) and browser (stdio) DISABLED in System -> MCP"
  todo "apply the default task goal template (see $ARTEX_DIR/data/templates/goal.md)"
}

set_admin_password() {
  log "setting admin password (username ARTEX, bcrypt in PostgreSQL)"
  [[ -f "$ARTEX_DIR/reset-password.sh" ]] || { fail "reset-password.sh missing"; exit 1; }
  ( cd "$ARTEX_DIR" && \
    printf '%s\n%s\n' "$ARTEX_ADMIN_PASSWORD" "$ARTEX_ADMIN_PASSWORD" \
      | ./reset-password.sh -y )
  ok "password set (value redacted)"
  echo "[aof] admin password set via reset-password.sh (value redacted)" >> "$LOG_FILE"
}

write_launcher() {
  log "writing /usr/local/bin/artex launcher"
  cat > /usr/local/bin/artex <<EOF
#!/usr/bin/env bash
cd $ARTEX_DIR
export ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:8000 ARTEX_SANDBOX=off
exec ./artex -addr $ARTEX_ADDR -proxy $ARTEX_PROXY \\
  -exec-uid -1 -exec-gid -1 -dev-insecure-no-isolation "\$@"
EOF
  chmod 0755 /usr/local/bin/artex
  warn "ARTeX listens on $ARTEX_ADDR and runs agents as ROOT with the sandbox DISABLED"
  if [[ "$ADDR_HOST" == "0.0.0.0" || "$ADDR_HOST" == "::" ]]; then
    warn "PUBLIC EXPOSURE: $ARTEX_ADDR is reachable on EVERY interface"
  fi
}

start_first_run() {
  log "first start (migrations + setup-token fallback)"
  ( cd "$ARTEX_DIR" && \
    ARTEX_LLM_PRIVATE_ENDPOINTS=127.0.0.1:8000 ARTEX_SANDBOX=off \
    setsid ./artex -addr "$ARTEX_ADDR" -proxy "$ARTEX_PROXY" \
      -exec-uid -1 -exec-gid -1 -dev-insecure-no-isolation \
      >> "$RUN_LOG" 2>&1 & )
  local i=0
  until curl -sS --max-time 2 -o /dev/null "http://${CHECK_HOST}:${ARTEX_PORT}/" 2>/dev/null; do
    i=$((i + 1))
    (( i <= 45 )) || { fail "ARTeX did not come up within 90s (first run)"; tail -n 50 "$RUN_LOG" >&2; exit 1; }
    sleep 2
  done
  ok "first start listening on $ARTEX_ADDR"
  grep -i "setup token" "$RUN_LOG" >> "$LOG_FILE" 2>/dev/null || true
}

stop_first_run() {
  pkill -f '[.]/artex' 2>/dev/null || true
  local i=0
  while curl -sS --max-time 2 -o /dev/null "http://${CHECK_HOST}:${ARTEX_PORT}/" 2>/dev/null; do
    i=$((i + 1)); (( i <= 15 )) || break; sleep 1
  done
  ok "first-run process stopped"
}

final_start() {
  if [[ "$(cat /proc/1/comm 2>/dev/null)" == "systemd" ]] && have systemctl; then
    cat > /etc/systemd/system/artex.service <<'EOF'
[Unit]
Description=ARTEX autonomous pentest platform
After=network.target postgresql.service

[Service]
Type=simple
WorkingDirectory=/root/Tools/ARTEX
ExecStart=/usr/local/bin/artex
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now artex >/dev/null 2>&1 || true
    ok "started via systemd (artex.service)"
  else
    setsid /usr/local/bin/artex >> "$RUN_LOG" 2>&1 &
    ok "started detached (setsid), log: $RUN_LOG"
  fi

  local i=0
  until curl -sS --max-time 2 -o /dev/null "http://${CHECK_HOST}:${ARTEX_PORT}/" 2>/dev/null; do
    i=$((i + 1))
    (( i <= 30 )) || { fail "ARTeX did not answer on ${CHECK_HOST}:${ARTEX_PORT} within 60s"; tail -n 50 "$RUN_LOG" >&2; exit 1; }
    sleep 2
  done
  ok "ARTeX is up on http://$ARTEX_ADDR (running in background)"
}

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
REQUIRED_BINS=(
  bash ls cat grep sed awk sort tr xargs wc head tail tee find which ps pkill
  env date timeout printf echo mkdir whoami nmap masscan curl wget
  ffuf gobuster feroxbuster dirb dirsearch nuclei sqlmap hydra john hashcat
  whatweb nikto wpscan wafw00f testssl openssl nc ncat socat ping dig nslookup host
  dnsx dnsrecon subfinder amass httpx katana naabu tlsx mapcidr uncover proxify
  gau waybackurls smbclient smbmap rpcclient enum4linux ldapsearch snmpwalk
  onesixtyone tftp ftp ssh scp rsync git jq python3 pip3 java
  msfconsole searchsploit vulnx tcpdump tshark bloodhound-python psexec.py
  secretsdump.py netexec nxc Responder.py dalfox commix ghauri xsser arjun
  paramspider kr apktool binwalk strings file sed cut base64 xxd unzip pdtm
)

verify_tooling() {
  log "verifying toolchain"
  local missing=0 c
  for c in "${REQUIRED_BINS[@]}"; do
    have "$c" && continue
    printf '  missing: %s\n' "$c" >&2
    missing=$((missing + 1))
  done
  if [[ -x "$ARTEX_DIR/artex" ]]; then ok "present: $ARTEX_DIR/artex"; else printf '  missing: %s\n' "$ARTEX_DIR/artex" >&2; missing=$((missing + 1)); fi
  if [[ $missing -eq 0 ]]; then
    ok "toolchain verified"
  else
    fail "$missing item(s) still missing"
    trap - ERR
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    log "check-only mode"
    verify_tooling
    exit $?
  fi
  log "starting system + toolchain + ARTeX bootstrap"
  preflight
  install_apt_tools
  install_pipx_tools
  install_go_tools
  install_pdtm_suite
  install_metasploit
  install_searchsploit
  link_bins "${HOME}/.local/bin" "${HOME}/go/bin" "$(go env GOPATH 2>/dev/null)/bin" "${HOME}/.pdtm/go/bin"
  write_path_env
  install_wordlists
  ensure_postgres
  ensure_db
  install_artex
  write_config
  install_skills
  write_templates
  write_launcher
  if curl -sS --max-time 2 -o /dev/null "http://${CHECK_HOST}:${ARTEX_PORT}/" 2>/dev/null; then
    ok "ARTeX already running on $ARTEX_ADDR; skipping bootstrap"
  else
    start_first_run
    set_admin_password
    stop_first_run
    final_start
  fi
  verify_tooling

  echo
  log "=== SUMMARY ==="
  ok "config: $ARTEX_DIR/config.json"
  ok "skills: $SKILL_DIR"
  ok "goal template: $ARTEX_DIR/data/templates/goal.md"
  ok "admin password: set (value redacted)"
  ok "URL: http://$ARTEX_ADDR"
  warn "ARTeX runs as ROOT with the sandbox DISABLED and is bound to $ARTEX_ADDR"
  if [[ "$ADDR_HOST" == "0.0.0.0" || "$ADDR_HOST" == "::" ]]; then
    warn "PUBLIC EXPOSURE: $ARTEX_ADDR is reachable on EVERY interface"
  fi

  if [[ ${#TODO_ITEMS[@]} -gt 0 ]]; then
    echo
    log "=== MANUAL TODO ==="
    local t
    for t in "${TODO_ITEMS[@]}"; do
      printf '  - %s\n' "$t"
    done
  fi
}

main "$@"
