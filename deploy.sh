#!/usr/bin/env bash
#
# Single-node Elasticsearch + Kibana + Fluentd, with TLS everywhere,
# secrets in keystores, and provisioned credentials for Terraform (DaC)
# and Fluentd log shipping.
#
#   ./deploy.sh up          # full deploy (default)
#   ./deploy.sh provision   # re-run role/user/API-key provisioning only
#   ./deploy.sh status      # health + endpoints
#   ./deploy.sh creds       # print generated credentials
#   ./deploy.sh clean       # tear down and wipe certs/secrets/volumes
#   ./deploy.sh cti-seed --mocker-org PATH   # seed the CTI platform with lab data
#
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

CERTS_DIR="$SCRIPT_DIR/certs"
SECRETS_DIR="$SCRIPT_DIR/secrets"
OUT_DIR="$SCRIPT_DIR/out"
ENV_FILE="$SCRIPT_DIR/.env"

# ---------------------------------------------------------------- defaults --
DEF_STACK_VERSION="9.5.0"
DEF_FLUENTD_VERSION="v1.17-1"
DEF_CLUSTER_NAME="es-single"
DEF_ES_PORT="9200"
DEF_KIBANA_PORT="5601"
DEF_FLUENTD_PORT="24224"
DEF_ES_HEAP="2g"
DEF_ES_MEM_LIMIT="4g"
DEF_LICENSE="basic"
# The cti-sync OpenCTI adapter's GraphQL contract was verified against this tag.
DEF_OPENCTI_VERSION="6.9.29"
# The cti-sync YETI adapter's API contract was verified against this tag;
# ArangoDB as in yeti-docker's prod compose (3.11), pinned to its patch release.
DEF_YETI_VERSION="2.13.1"
DEF_YETI_ARANGO_VERSION="3.11.14"
# Last ArangoDB release that runs without AVX.
YETI_ARANGO_NOAVX_VERSION="3.8.9"

EXTRA_SANS=()
ROTATE_KEYS="no"
CTI_TOKEN_CHANGED="no"
ASSUME_YES="no"

# ----------------------------------------------------------------- helpers --
c_red=$'\033[31m'; c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_dim=$'\033[2m'; c_off=$'\033[0m'
log()  { printf '%s==>%s %s\n' "$c_grn" "$c_off" "$*"; }
step() { printf '\n%s==>%s %s\n' "$c_grn" "$c_off" "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_ylw" "$c_off" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }
dim()  { printf '%s    %s%s\n' "$c_dim" "$*" "$c_off"; }

# Random alnum secret. Subshell so `head` closing the pipe can't trip pipefail.
gen_secret() (
  set +o pipefail
  LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c "${1:-24}"
)

# Random UUIDv4 (OpenCTI admin token and connector IDs must be UUIDv4).
gen_uuid() {
  if [[ -r /proc/sys/kernel/random/uuid ]]; then
    cat /proc/sys/kernel/random/uuid
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import uuid; print(uuid.uuid4())'
  else
    gen_uuid_bash
  fi
}

# Pure-bash fallback: 16 random bytes with the v4 version and RFC 4122
# variant bits set.
gen_uuid_bash() {
  local -a b
  read -ra b <<< "$(od -An -tx1 -N16 /dev/urandom | tr -s ' \n' '  ')"
  b[6]="$(printf '%02x' $(( (16#${b[6]} & 0x0f) | 0x40 )))"
  b[8]="$(printf '%02x' $(( (16#${b[8]} & 0x3f) | 0x80 )))"
  printf '%s%s%s%s-%s%s-%s%s-%s%s-%s%s%s%s%s%s\n' "${b[@]}"
}

validate_uuid4() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] \
    || die "$name must be a lowercase UUIDv4"
}

json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

# .env is sourced by bash *and* parsed by Compose, which also interpolates
# ${...} inside values. Rather than escape for two grammars, reject the five
# characters that break either one.
validate_secret() {
  local name="$1" value="$2"
  [[ -n "$value" ]] || die "$name is empty"
  (( ${#value} >= 8 )) || die "$name must be at least 8 characters"
  if [[ "$value" == *['"'\'\\\$\`]* ]]; then
    die "$name cannot contain \" ' \\ \$ or \` -- these break .env parsing.
    Everything else printable is fine, e.g. --password 'S0me-l0ng!p@ss#phrase'"
  fi
}

require_env() {
  [[ -f "$ENV_FILE" ]] || die "no .env found -- run './deploy.sh up' first"
}

usage() {
  sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

Options:
  --password PASS         elastic superuser password        (default: generated)
  --version VER           Elastic Stack version             (default: 9.5.0)
  --cluster-name NAME     cluster.name                      (default: es-single)
  --es-port PORT          host port for Elasticsearch       (default: 9200)
  --kibana-port PORT      host port for Kibana              (default: 5601)
  --fluentd-port PORT     host port for Fluentd forward     (default: 24224)
  --heap SIZE             JVM heap, Xms=Xmx                 (default: 2g)
  --mem-limit SIZE        container memory limit            (default: 4g)
  --license TYPE          basic | trial                     (default: basic)
  --engine NAME           auto | docker | podman            (default: auto)
  --san NAME              extra DNS SAN on the certs (repeatable)
  --rotate-keys           re-issue the Terraform API key
  --cti MODE              none | opencti | yeti | external  (default: none)
  --cti-type TYPE         opencti | yeti   (external mode; bundled modes set it)
  --cti-url URL           CTI platform base URL, as seen from the containers
                          (external mode; bundled modes set it)
  --cti-token-file FILE   platform API token, copied to secrets/cti_token (0600)
  --cti-feed-key KEY      abuse.ch Auth-Key; enables the ThreatFox and URLhaus
                          connectors (--cti opencti only). The key is placed in
                          the connector feed URL and may appear in their error logs.
  --mocker-org PATH       mocker org.yaml (cti-seed only)
  -y, --yes               don't prompt for confirmation
  -h, --help              this

Values already present in .env are reused; flags override them.
EOF
}

# ------------------------------------------------------------- arg parsing --
CMD="up"
case "${1:-}" in
  up|provision|status|creds|clean|cti-seed) CMD="$1"; shift ;;
  -h|--help) usage; exit 0 ;;
esac

# OPT_* are read indirectly by resolve(), which shellcheck cannot follow.
# shellcheck disable=SC2034
while [[ $# -gt 0 ]]; do
  case "$1" in
    --password)     OPT_ELASTIC_PASSWORD="$2"; shift 2 ;;
    --version)      OPT_STACK_VERSION="$2";    shift 2 ;;
    --cluster-name) OPT_CLUSTER_NAME="$2";     shift 2 ;;
    --es-port)      OPT_ES_PORT="$2";          shift 2 ;;
    --kibana-port)  OPT_KIBANA_PORT="$2";      shift 2 ;;
    --fluentd-port) OPT_FLUENTD_PORT="$2";     shift 2 ;;
    --heap)         OPT_ES_HEAP="$2";          shift 2 ;;
    --mem-limit)    OPT_ES_MEM_LIMIT="$2";     shift 2 ;;
    --license)      OPT_LICENSE="$2";          shift 2 ;;
    --engine)       OPT_ENGINE="$2";           shift 2 ;;
    --san)          EXTRA_SANS+=("$2");        shift 2 ;;
    --rotate-keys)  ROTATE_KEYS="yes";         shift ;;
    --cti)          OPT_CTI_MODE="$2";         shift 2 ;;
    --cti-type)     OPT_CTI_TYPE="$2";         shift 2 ;;
    --cti-url)      OPT_CTI_URL="$2";          shift 2 ;;
    --cti-token-file) OPT_CTI_TOKEN_FILE="$2"; shift 2 ;;
    --cti-feed-key) OPT_ABUSECH_AUTH_KEY="$2"; shift 2 ;;
    --mocker-org)   OPT_MOCKER_ORG="$2";       shift 2 ;;
    -y|--yes)       ASSUME_YES="yes";          shift ;;
    -h|--help)      usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

# --------------------------------------------- 1. engine detection + checks --
# Populates RUNTIME, COMPOSE, ROOTLESS, SELINUX_LABEL and MEMORY_LOCK.
detect_engine() {
  local want="${OPT_ENGINE:-${CONTAINER_ENGINE:-auto}}"

  if [[ "$want" == "auto" ]]; then
    # The podman-docker package puts podman behind /usr/bin/docker, so ask
    # what it really is rather than trusting the name.
    if command -v docker >/dev/null 2>&1 && ! docker --version 2>/dev/null | grep -qi podman; then
      want="docker"
    elif command -v podman >/dev/null 2>&1; then
      want="podman"
    else
      die "neither docker nor podman found on PATH"
    fi
  fi

  case "$want" in
    docker)
      RUNTIME=(docker)
      docker compose version >/dev/null 2>&1 \
        || die "docker compose v2 plugin not available"
      COMPOSE=(docker compose)
      ;;
    podman)
      command -v podman >/dev/null 2>&1 || die "podman not found on PATH"
      RUNTIME=(podman)
      # Preference order: real compose v2 driving the podman socket (best
      # fidelity, notably for depends_on healthcheck conditions), then
      # podman's own wrapper, then podman-compose.
      if [[ -n "${DOCKER_HOST:-}" ]] && command -v docker >/dev/null 2>&1 \
         && docker compose version >/dev/null 2>&1; then
        COMPOSE=(docker compose)
      elif podman compose version >/dev/null 2>&1; then
        COMPOSE=(podman compose)
      elif command -v podman-compose >/dev/null 2>&1; then
        COMPOSE=(podman-compose)
        warn "using podman-compose; its depends_on condition support is weak."
        dim "This script sequences services itself, so it should still work."
      else
        die "no compose implementation found. Install one of:
    sudo zypper install docker-compose   # then export DOCKER_HOST, see README
    sudo zypper install podman-compose"
      fi
      ;;
    *) die "--engine must be auto, docker or podman" ;;
  esac

  "${RUNTIME[@]}" info >/dev/null 2>&1 \
    || die "cannot talk to the ${RUNTIME[0]} service"

  log "engine: ${RUNTIME[*]}   compose: ${COMPOSE[*]}"
}

# Rootless podman cannot raise RLIMIT_MEMLOCK above the invoking user's hard
# limit, so bootstrap.memory_lock=true fails Elasticsearch's bootstrap check
# and the node exits. Detect it and turn memory locking off instead.
detect_rootless() {
  ROOTLESS="no"
  if [[ "${RUNTIME[0]}" == "podman" ]]; then
    [[ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" == "true" ]] \
      && ROOTLESS="yes"
  fi

  DETECTED_MEMORY_LOCK="true"
  MEMLOCK_BYTES=""
  if [[ "$ROOTLESS" == "yes" ]]; then
    local hard
    hard="$(ulimit -Hl 2>/dev/null || echo unlimited)"
    if [[ "$hard" == "unlimited" ]]; then
      log "rootless podman, but memlock is unlimited -- keeping memory_lock on"
    else
      DETECTED_MEMORY_LOCK="false"
      MEMLOCK_BYTES=$(( hard * 1024 ))
      warn "rootless podman: memlock hard limit is ${hard}KB, so"
      warn "bootstrap.memory_lock has been turned OFF for this deployment."
      dim "The heap may be swapped out. To lock memory instead, either run"
      dim "rootful (sudo ./deploy.sh) or raise the limit for your user:"
      dim "  sudo mkdir -p /etc/systemd/system/user@\$(id -u).service.d"
      dim "  printf '[Service]\\nLimitMEMLOCK=infinity\\n' | sudo tee \\"
      dim "    /etc/systemd/system/user@\$(id -u).service.d/memlock.conf"
      dim "  sudo systemctl daemon-reload && loginctl terminate-user \$(id -un)"
      dim "Disabling swap on the host achieves the same end."
    fi
  fi
}

# Rootless podman's cgroup v2 scope only gets controllers systemd delegates
# to user@<uid>.service. Most distros delegate just "pids" by default; the
# compose file's mem_limit: needs "memory" too, or runc fails deep inside
# `compose up` with a cryptic "no such file or directory" on memory.swap.max.
detect_cgroup_delegation() {
  DELEGATED_MEMORY="yes"
  [[ "$ROOTLESS" == "yes" ]] || return 0

  local rel controllers
  rel="$(awk -F: '$1==0{print $3}' /proc/self/cgroup 2>/dev/null)"
  [[ -n "$rel" && -r "/sys/fs/cgroup${rel}/cgroup.controllers" ]] || return 0
  controllers="$(cat "/sys/fs/cgroup${rel}/cgroup.controllers" 2>/dev/null)"

  if [[ " $controllers " != *" memory "* ]]; then
    DELEGATED_MEMORY="no"
    warn "rootless podman: the \"memory\" cgroup controller isn't delegated"
    warn "to your user session, so container memory limits (mem_limit: in"
    warn "docker-compose.yml) cannot be enforced -- 'compose up' will fail."
    dim "Fix by delegating it, then log out/in (or reboot):"
    dim "  sudo mkdir -p /etc/systemd/system/user@\$(id -u).service.d"
    dim "  printf '[Service]\\nDelegate=cpu cpuset io memory pids\\n' | sudo tee \\"
    dim "    /etc/systemd/system/user@\$(id -u).service.d/delegate.conf"
    dim "  sudo systemctl daemon-reload && loginctl terminate-user \$(id -un)"
  fi
}

# New Tumbleweed installs (snapshot 20250211 onward) default to SELinux
# enforcing; older ones kept AppArmor. Bind mounts need :z under the former.
# Read /sys/fs/selinux/enforce directly rather than relying on getenforce(1),
# which isn't installed by default on some systems even when SELinux is on.
detect_selinux() {
  DETECTED_SELINUX_LABEL=""
  MOUNT_OPT=""
  local enforcing="no"
  if [[ -r /sys/fs/selinux/enforce ]]; then
    [[ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" == "1" ]] && enforcing="yes"
  elif command -v getenforce >/dev/null 2>&1; then
    [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]] && enforcing="yes"
  fi

  if [[ "$enforcing" == "yes" ]]; then
    DETECTED_SELINUX_LABEL=",z"
    MOUNT_OPT=":z"
    log "SELinux enforcing -- bind mounts will be relabelled (:z)"
  fi
}

# Written only when something needs overriding, and passed as an extra -f.
write_overrides() {
  local f="$SCRIPT_DIR/compose.override.yml"
  rm -f "$f"
  if [[ -n "$MEMLOCK_BYTES" ]]; then
    cat > "$f" <<EOF
# Generated by deploy.sh for rootless podman. ulimits is a mapping, so this
# replaces the memlock key cleanly rather than appending to it.
services:
  es01:
    ulimits:
      memlock:
        soft: ${MEMLOCK_BYTES}
        hard: ${MEMLOCK_BYTES}
EOF
    COMPOSE+=(-f docker-compose.yml -f compose.override.yml)
    log "wrote compose.override.yml (memlock clamped to ${MEMLOCK_BYTES} bytes)"
  fi
}

preflight() {
  detect_engine
  detect_rootless
  detect_cgroup_delegation
  detect_selinux

  if [[ "$(uname -s)" == "Linux" ]]; then
    local mmc
    mmc="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
    if (( mmc < 262144 )); then
      warn "vm.max_map_count is $mmc; Elasticsearch wants >= 262144."
      dim "sudo sysctl -w vm.max_map_count=262144"
      dim "echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elasticsearch.conf"
    fi
  fi
}

# ---------------------------------------------------------------- 2. config --
# Precedence: CLI flag > existing .env > default.
resolve() {
  local name="$1" default="$2" opt="OPT_$1"
  if [[ -n "${!opt:-}" ]]; then printf '%s' "${!opt}"
  elif [[ -n "${!name:-}" ]]; then printf '%s' "${!name}"
  else printf '%s' "$default"; fi
}

load_config() {
  if [[ -f "$ENV_FILE" ]]; then
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE" || die "$ENV_FILE is not parseable -- fix or delete it"
    set +a
  fi

  STACK_VERSION="$(resolve STACK_VERSION   "$DEF_STACK_VERSION")"
  FLUENTD_VERSION="$(resolve FLUENTD_VERSION "$DEF_FLUENTD_VERSION")"
  CLUSTER_NAME="$(resolve CLUSTER_NAME     "$DEF_CLUSTER_NAME")"
  ES_PORT="$(resolve ES_PORT               "$DEF_ES_PORT")"
  KIBANA_PORT="$(resolve KIBANA_PORT       "$DEF_KIBANA_PORT")"
  FLUENTD_PORT="$(resolve FLUENTD_PORT     "$DEF_FLUENTD_PORT")"
  ES_HEAP="$(resolve ES_HEAP               "$DEF_ES_HEAP")"
  ES_MEM_LIMIT="$(resolve ES_MEM_LIMIT     "$DEF_ES_MEM_LIMIT")"
  LICENSE="$(resolve LICENSE               "$DEF_LICENSE")"

  ELASTIC_PASSWORD="$(resolve ELASTIC_PASSWORD "$(gen_secret 24)")"
  KIBANA_PASSWORD="$(resolve KIBANA_PASSWORD   "$(gen_secret 24)")"
  FLUENTD_PASSWORD="$(resolve FLUENTD_PASSWORD "$(gen_secret 24)")"
  TERRAFORM_PASSWORD="$(resolve TERRAFORM_PASSWORD "$(gen_secret 24)")"
  KBN_SO_KEY="$(resolve KBN_SO_KEY         "$(gen_secret 48)")"
  KBN_REPORT_KEY="$(resolve KBN_REPORT_KEY "$(gen_secret 48)")"
  KBN_SEC_KEY="$(resolve KBN_SEC_KEY       "$(gen_secret 48)")"
  CTI_SYNC_PASSWORD="$(resolve CTI_SYNC_PASSWORD "$(gen_secret 24)")"

  # Engine-derived, so a stale .env must never win over fresh detection.
  MEMORY_LOCK="${DETECTED_MEMORY_LOCK:-true}"
  SELINUX_LABEL="${DETECTED_SELINUX_LABEL:-}"

  local n
  for n in ELASTIC_PASSWORD KIBANA_PASSWORD FLUENTD_PASSWORD TERRAFORM_PASSWORD \
           KBN_SO_KEY KBN_REPORT_KEY KBN_SEC_KEY CTI_SYNC_PASSWORD; do
    validate_secret "$n" "${!n}"
  done

  ES_IMAGE="docker.elastic.co/elasticsearch/elasticsearch:${STACK_VERSION}"
  KB_IMAGE="docker.elastic.co/kibana/kibana:${STACK_VERSION}"

  load_cti_config

  local -a prof
  read -ra prof <<< "$(cti_profiles)"
  if (( ${#prof[@]} > 0 )); then
    COMPOSE+=("${prof[@]}")
  fi
}

# CTI_MODE is none, a bundled platform (opencti, yeti) or external. Bundled
# modes pin CTI_TYPE and CTI_URL to the in-network service.
load_cti_config() {
  CTI_MODE="$(resolve CTI_MODE             none)"
  CTI_TYPE="$(resolve CTI_TYPE             "")"
  CTI_URL="$(resolve CTI_URL               "")"
  CTI_SYNC_VERSION="$(resolve CTI_SYNC_VERSION dev)"
  # cti-sync tuning, read from .env or the environment and kept in .env.
  CTI_SYNC_INTERVAL="$(resolve CTI_SYNC_INTERVAL 900)"
  CTI_FULL_RESYNC="$(resolve CTI_FULL_RESYNC     86400)"
  YETI_TAGS="$(resolve YETI_TAGS                 "")"
  [[ "$CTI_SYNC_INTERVAL" =~ ^[1-9][0-9]*$ ]] || die "CTI_SYNC_INTERVAL must be a positive number of seconds"
  [[ "$CTI_FULL_RESYNC" =~ ^[1-9][0-9]*$ ]]   || die "CTI_FULL_RESYNC must be a positive number of seconds"
  [[ "$YETI_TAGS" =~ ^[A-Za-z0-9._:,\ -]*$ ]] || die "YETI_TAGS may only contain letters, digits, spaces and . _ : , -"

  case "$CTI_MODE" in
    none) ;;
    opencti) CTI_TYPE="opencti"; CTI_URL="http://opencti:8080" ;;
    # The YETI adapter appends /api/v2 itself, so this is the bare base URL.
    yeti)    CTI_TYPE="yeti";    CTI_URL="http://yeti-api:8000" ;;
    external)
      if [[ -z "$CTI_URL" || -z "$CTI_TYPE" ]] \
         || [[ -z "${OPT_CTI_TOKEN_FILE:-}" && ! -f "$SECRETS_DIR/cti_token" ]]; then
        die "external CTI needs --cti-url, --cti-type and --cti-token-file"
      fi
      case "$CTI_TYPE" in
        opencti|yeti) ;;
        *) die "--cti-type must be opencti or yeti" ;;
      esac
      ;;
    *) die "--cti must be none, opencti, yeti or external" ;;
  esac

  if [[ "$CTI_URL" == *['"'\'\\\$\`]* ]]; then
    die "--cti-url cannot contain \" ' \\ \$ or \` -- these break .env parsing"
  fi
  if [[ -n "${OPT_CTI_TOKEN_FILE:-}" ]]; then
    [[ -f "$OPT_CTI_TOKEN_FILE" && -r "$OPT_CTI_TOKEN_FILE" ]] \
      || die "cannot read --cti-token-file $OPT_CTI_TOKEN_FILE"
    [[ -s "$OPT_CTI_TOKEN_FILE" ]] || die "--cti-token-file $OPT_CTI_TOKEN_FILE is empty"
  fi

  load_opencti_config
  load_yeti_config
}

# Bundled OpenCTI settings. Generated and validated only in opencti mode; other
# modes carry whatever .env already holds (possibly nothing) through untouched,
# and the compose file reads them as ${VAR:-}.
load_opencti_config() {
  if [[ "$CTI_MODE" != "opencti" ]]; then
    local v
    for v in OPENCTI_VERSION OPENCTI_ADMIN_EMAIL OPENCTI_ADMIN_PASSWORD \
             OPENCTI_ADMIN_TOKEN OPENCTI_HEALTHCHECK_KEY OPENCTI_MINIO_USER \
             OPENCTI_MINIO_PASSWORD OPENCTI_RABBITMQ_USER OPENCTI_RABBITMQ_PASSWORD \
             OPENCTI_CONNECTOR_MITRE_ID OPENCTI_CONNECTOR_THREATFOX_ID \
             OPENCTI_CONNECTOR_URLHAUS_ID ABUSECH_AUTH_KEY; do
      printf -v "$v" '%s' "$(resolve "$v" "")"
    done
    if [[ -n "${OPT_ABUSECH_AUTH_KEY:-}" ]]; then
      warn "--cti-feed-key is only used with --cti opencti; keeping it in .env for later"
    fi
    return 0
  fi

  OPENCTI_VERSION="$(resolve OPENCTI_VERSION         "$DEF_OPENCTI_VERSION")"
  OPENCTI_ADMIN_EMAIL="$(resolve OPENCTI_ADMIN_EMAIL "admin@lab.local")"
  OPENCTI_ADMIN_PASSWORD="$(resolve OPENCTI_ADMIN_PASSWORD   "$(gen_secret 24)")"
  OPENCTI_ADMIN_TOKEN="$(resolve OPENCTI_ADMIN_TOKEN         "$(gen_uuid)")"
  OPENCTI_HEALTHCHECK_KEY="$(resolve OPENCTI_HEALTHCHECK_KEY "$(gen_secret 32)")"
  OPENCTI_MINIO_USER="$(resolve OPENCTI_MINIO_USER           opencti)"
  OPENCTI_MINIO_PASSWORD="$(resolve OPENCTI_MINIO_PASSWORD   "$(gen_secret 24)")"
  OPENCTI_RABBITMQ_USER="$(resolve OPENCTI_RABBITMQ_USER     opencti)"
  OPENCTI_RABBITMQ_PASSWORD="$(resolve OPENCTI_RABBITMQ_PASSWORD "$(gen_secret 24)")"
  OPENCTI_CONNECTOR_MITRE_ID="$(resolve OPENCTI_CONNECTOR_MITRE_ID         "$(gen_uuid)")"
  OPENCTI_CONNECTOR_THREATFOX_ID="$(resolve OPENCTI_CONNECTOR_THREATFOX_ID "$(gen_uuid)")"
  OPENCTI_CONNECTOR_URLHAUS_ID="$(resolve OPENCTI_CONNECTOR_URLHAUS_ID     "$(gen_uuid)")"
  ABUSECH_AUTH_KEY="$(resolve ABUSECH_AUTH_KEY "")"

  local n
  for n in OPENCTI_ADMIN_PASSWORD OPENCTI_HEALTHCHECK_KEY \
           OPENCTI_MINIO_PASSWORD OPENCTI_RABBITMQ_PASSWORD; do
    validate_secret "$n" "${!n}"
  done
  for n in OPENCTI_ADMIN_TOKEN OPENCTI_CONNECTOR_MITRE_ID \
           OPENCTI_CONNECTOR_THREATFOX_ID OPENCTI_CONNECTOR_URLHAUS_ID; do
    validate_uuid4 "$n" "${!n}"
  done
  for n in OPENCTI_VERSION OPENCTI_ADMIN_EMAIL OPENCTI_MINIO_USER OPENCTI_RABBITMQ_USER; do
    [[ "${!n}" =~ ^[A-Za-z0-9._@+-]+$ ]] || die "$n may only contain letters, digits and . _ @ + -"
  done
  # Goes into the abuse.ch export URL path.
  if [[ -n "$ABUSECH_AUTH_KEY" && ! "$ABUSECH_AUTH_KEY" =~ ^[A-Za-z0-9_-]+$ ]]; then
    die "--cti-feed-key may only contain letters, digits, _ and -"
  fi
}

# Bundled YETI settings, handled like the OpenCTI ones above: generated and
# validated only in yeti mode, passed through untouched otherwise.
load_yeti_config() {
  if [[ "$CTI_MODE" != "yeti" ]]; then
    local v
    for v in YETI_VERSION YETI_ARANGO_VERSION YETI_ADMIN_PASSWORD YETI_AUTH_SECRET; do
      printf -v "$v" '%s' "$(resolve "$v" "")"
    done
    return 0
  fi

  YETI_VERSION="$(resolve YETI_VERSION               "$DEF_YETI_VERSION")"
  YETI_ARANGO_VERSION="$(resolve YETI_ARANGO_VERSION "$DEF_YETI_ARANGO_VERSION")"
  YETI_ADMIN_PASSWORD="$(resolve YETI_ADMIN_PASSWORD "$(gen_secret 24)")"
  YETI_AUTH_SECRET="$(resolve YETI_AUTH_SECRET       "$(gen_secret 64)")"

  # ArangoDB 3.10+ needs AVX on x86_64 (the flag does not exist elsewhere,
  # e.g. on arm64, where the default image is fine).
  if [[ "$(uname -m)" == "x86_64" && -r /proc/cpuinfo ]] && ! grep -qw avx /proc/cpuinfo; then
    if [[ "$YETI_ARANGO_VERSION" != "$YETI_ARANGO_NOAVX_VERSION" ]]; then
      warn "this CPU has no AVX; using ArangoDB ${YETI_ARANGO_NOAVX_VERSION} instead of ${YETI_ARANGO_VERSION} for YETI"
    fi
    YETI_ARANGO_VERSION="$YETI_ARANGO_NOAVX_VERSION"
  fi

  local n
  for n in YETI_ADMIN_PASSWORD YETI_AUTH_SECRET; do
    validate_secret "$n" "${!n}"
  done
  for n in YETI_VERSION YETI_ARANGO_VERSION; do
    [[ "${!n}" =~ ^[A-Za-z0-9._-]+$ ]] || die "$n may only contain letters, digits and . _ -"
  done
}

# Echoes the compose --profile args for the current CTI_MODE.
cti_profiles() {
  case "$CTI_MODE" in
    none)            ;;
    opencti)
      if [[ -n "$ABUSECH_AUTH_KEY" ]]; then
        printf '%s\n' "--profile cti --profile opencti --profile opencti-abusech"
      else
        printf '%s\n' "--profile cti --profile opencti"
      fi
      ;;
    yeti)            printf '%s\n' "--profile cti --profile yeti" ;;
    *)               printf '%s\n' "--profile cti" ;;
  esac
}

write_env() {
  # Subshell so the restrictive umask (avoids a world-readable window before
  # chmod below) doesn't leak into the rest of the script.
  (
  umask 077
  cat > "$ENV_FILE" <<EOF
# Generated by deploy.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ). Contains secrets.
STACK_VERSION="${STACK_VERSION}"
FLUENTD_VERSION="${FLUENTD_VERSION}"
CLUSTER_NAME="${CLUSTER_NAME}"
ES_PORT="${ES_PORT}"
KIBANA_PORT="${KIBANA_PORT}"
FLUENTD_PORT="${FLUENTD_PORT}"
ES_HEAP="${ES_HEAP}"
ES_MEM_LIMIT="${ES_MEM_LIMIT}"
LICENSE="${LICENSE}"
MEMORY_LOCK="${MEMORY_LOCK:-true}"
SELINUX_LABEL="${SELINUX_LABEL:-}"

ELASTIC_PASSWORD="${ELASTIC_PASSWORD}"
KIBANA_PASSWORD="${KIBANA_PASSWORD}"
FLUENTD_PASSWORD="${FLUENTD_PASSWORD}"
TERRAFORM_PASSWORD="${TERRAFORM_PASSWORD}"

KBN_SO_KEY="${KBN_SO_KEY}"
KBN_REPORT_KEY="${KBN_REPORT_KEY}"
KBN_SEC_KEY="${KBN_SEC_KEY}"

CTI_MODE="${CTI_MODE}"
CTI_TYPE="${CTI_TYPE}"
CTI_URL="${CTI_URL}"
CTI_SYNC_VERSION="${CTI_SYNC_VERSION}"
CTI_SYNC_PASSWORD="${CTI_SYNC_PASSWORD}"
CTI_SYNC_INTERVAL="${CTI_SYNC_INTERVAL}"
CTI_FULL_RESYNC="${CTI_FULL_RESYNC}"
YETI_TAGS="${YETI_TAGS}"

OPENCTI_VERSION="${OPENCTI_VERSION}"
OPENCTI_ADMIN_EMAIL="${OPENCTI_ADMIN_EMAIL}"
OPENCTI_ADMIN_PASSWORD="${OPENCTI_ADMIN_PASSWORD}"
OPENCTI_ADMIN_TOKEN="${OPENCTI_ADMIN_TOKEN}"
OPENCTI_HEALTHCHECK_KEY="${OPENCTI_HEALTHCHECK_KEY}"
OPENCTI_MINIO_USER="${OPENCTI_MINIO_USER}"
OPENCTI_MINIO_PASSWORD="${OPENCTI_MINIO_PASSWORD}"
OPENCTI_RABBITMQ_USER="${OPENCTI_RABBITMQ_USER}"
OPENCTI_RABBITMQ_PASSWORD="${OPENCTI_RABBITMQ_PASSWORD}"
OPENCTI_CONNECTOR_MITRE_ID="${OPENCTI_CONNECTOR_MITRE_ID}"
OPENCTI_CONNECTOR_THREATFOX_ID="${OPENCTI_CONNECTOR_THREATFOX_ID}"
OPENCTI_CONNECTOR_URLHAUS_ID="${OPENCTI_CONNECTOR_URLHAUS_ID}"
ABUSECH_AUTH_KEY="${ABUSECH_AUTH_KEY}"

YETI_VERSION="${YETI_VERSION}"
YETI_ARANGO_VERSION="${YETI_ARANGO_VERSION}"
YETI_ADMIN_PASSWORD="${YETI_ADMIN_PASSWORD}"
YETI_AUTH_SECRET="${YETI_AUTH_SECRET}"
EOF
  )
  chmod 600 "$ENV_FILE"
  log "wrote $ENV_FILE (0600)"
}

# ------------------------------------------------------------------- 3. PKI --
gen_certs() {
  if [[ -f "$CERTS_DIR/ca/ca.crt" && -f "$CERTS_DIR/es01/es01.crt" ]]; then
    log "certificates already present, skipping"
    return
  fi

  mkdir -p "$CERTS_DIR"

  local es_dns='es01, localhost' kb_dns='kibana, localhost' san
  for san in "${EXTRA_SANS[@]:-}"; do
    [[ -z "$san" ]] && continue
    es_dns+=", $san"; kb_dns+=", $san"
  done

  cat > "$CERTS_DIR/instances.yml" <<EOF
instances:
  - name: es01
    dns: [${es_dns}]
    ip: [127.0.0.1]
  - name: kibana
    dns: [${kb_dns}]
    ip: [127.0.0.1]
EOF

  log "issuing CA + PEM certificates via elasticsearch-certutil"
  "${RUNTIME[@]}" run --rm -u 0 -v "$CERTS_DIR:/certs${MOUNT_OPT:-}" "$ES_IMAGE" bash -c '
    set -e
    if [ ! -f /certs/ca/ca.crt ]; then
      elasticsearch-certutil ca --silent --pem -out /certs/ca.zip
      unzip -q -o /certs/ca.zip -d /certs
    fi
    elasticsearch-certutil cert --silent --pem \
      -out /certs/certs.zip --in /certs/instances.yml \
      --ca-cert /certs/ca/ca.crt --ca-key /certs/ca/ca.key
    unzip -q -o /certs/certs.zip -d /certs
    rm -f /certs/ca.zip /certs/certs.zip
    chown -R 1000:0 /certs
    find /certs -type d -exec chmod 755 {} \;
    find /certs -type f -name "*.crt" -exec chmod 644 {} \;
    find /certs -type f -name "*.key" -exec chmod 640 {} \;
  '
  log "certificates in ./certs (CA: certs/ca/ca.crt)"
}

# ------------------------------------------------------------- 4. keystores --
gen_keystores() {
  mkdir -p "$SECRETS_DIR"

  if [[ ! -f "$SECRETS_DIR/elasticsearch.keystore" ]]; then
    log "creating elasticsearch.keystore (bootstrap.password)"
    "${RUNTIME[@]}" run --rm -u 0 -v "$SECRETS_DIR:/secrets${MOUNT_OPT:-}" \
      -e EP="$ELASTIC_PASSWORD" "$ES_IMAGE" bash -c '
        set -e
        cd /usr/share/elasticsearch
        rm -f config/elasticsearch.keystore
        bin/elasticsearch-keystore create >/dev/null
        printf "%s" "$EP" | bin/elasticsearch-keystore add -f -x bootstrap.password
        cp config/elasticsearch.keystore /secrets/elasticsearch.keystore
        chown 1000:0 /secrets/elasticsearch.keystore
        chmod 660 /secrets/elasticsearch.keystore
      '
  else
    log "elasticsearch.keystore already present, skipping"
  fi

  if [[ ! -f "$SECRETS_DIR/kibana.keystore" ]]; then
    log "creating kibana.keystore (es password + encryption keys)"
    "${RUNTIME[@]}" run --rm -u 0 -v "$SECRETS_DIR:/secrets${MOUNT_OPT:-}" \
      -e KP="$KIBANA_PASSWORD" \
      -e K_SO="$KBN_SO_KEY" -e K_REP="$KBN_REPORT_KEY" -e K_SEC="$KBN_SEC_KEY" \
      "$KB_IMAGE" bash -c '
        set -e
        cd /usr/share/kibana
        rm -f config/kibana.keystore
        bin/kibana-keystore create >/dev/null
        printf "%s" "$KP"   | bin/kibana-keystore add -f --stdin elasticsearch.password
        printf "%s" "$K_SO" | bin/kibana-keystore add -f --stdin xpack.encryptedSavedObjects.encryptionKey
        printf "%s" "$K_REP"| bin/kibana-keystore add -f --stdin xpack.reporting.encryptionKey
        printf "%s" "$K_SEC"| bin/kibana-keystore add -f --stdin xpack.security.encryptionKey
        cp config/kibana.keystore /secrets/kibana.keystore
        chown 1000:0 /secrets/kibana.keystore
        chmod 660 /secrets/kibana.keystore
      '
  else
    log "kibana.keystore already present, skipping"
  fi
}

# cti-sync runs as uid 10001, and the token must stay 0600, so hand the file to
# that uid from inside a container (it maps to a subuid under rootless podman).
# Only touched when --cti-token-file is given; the token is never printed.
install_cti_token() {
  [[ -n "${OPT_CTI_TOKEN_FILE:-}" ]] || return 0
  if [[ "$CTI_MODE" != "external" ]]; then
    warn "--cti-token-file is only used with --cti external; ignoring it"
    return 0
  fi
  mkdir -p "$SECRETS_DIR"
  (
  umask 077
  rm -f "$SECRETS_DIR/cti_token"
  cp "$OPT_CTI_TOKEN_FILE" "$SECRETS_DIR/cti_token"
  )
  chmod 600 "$SECRETS_DIR/cti_token"
  "${RUNTIME[@]}" run --rm -u 0 -v "$SECRETS_DIR:/secrets${MOUNT_OPT:-}" "$ES_IMAGE" \
    sh -c 'chown 10001:10001 /secrets/cti_token && chmod 600 /secrets/cti_token'
  # The file is replaced (new inode), and a single-file bind mount keeps the
  # old one, so do_up must recreate cti-sync for the new token to be seen.
  CTI_TOKEN_CHANGED="yes"
  log "installed secrets/cti_token (0600, owned by the cti-sync uid)"
}

# Hook for bundled platforms: Tasks 8 (opencti) and 10 (yeti) start their
# stack here and write secrets/cti_token. Nothing to do for external.
cti_bundled_up() {
  case "$CTI_MODE" in
    opencti) opencti_up ;;
    yeti)    yeti_up ;;
    *)       : ;;
  esac
}

# Writes a bundled platform's token ($2, described by $1) to secrets/cti_token
# (0600, cti-sync uid) from inside a container: under rootless podman the
# existing file belongs to a subuid the host user cannot read. The token
# travels by env name only (never argv), and the file is only rewritten, and
# cti-sync recreated, on change.
install_bundled_token() {
  local what="$1" rc=0
  mkdir -p "$SECRETS_DIR"
  # The script is single-quoted on purpose: it expands inside the container.
  # shellcheck disable=SC2016
  CTI_TOKEN_VALUE="$2" \
    "${RUNTIME[@]}" run --rm -u 0 -e CTI_TOKEN_VALUE \
    -v "$SECRETS_DIR:/secrets${MOUNT_OPT:-}" "$ES_IMAGE" sh -c '
      t=/secrets/cti_token; changed=0
      if [ ! -f "$t" ] || [ "$(cat "$t")" != "$CTI_TOKEN_VALUE" ]; then
        umask 077
        printf "%s" "$CTI_TOKEN_VALUE" > "$t.new" && mv -f "$t.new" "$t" || exit 1
        changed=1
      fi
      chown 10001:10001 "$t" && chmod 600 "$t" || exit 1
      [ "$changed" = 1 ] && exit 10
      exit 0' || rc=$?
  case "$rc" in
    0)  log "secrets/cti_token already holds the ${what}" ;;
    10) CTI_TOKEN_CHANGED="yes"
        log "wrote the ${what} to secrets/cti_token (0600, cti-sync uid)" ;;
    *)  die "could not write secrets/cti_token" ;;
  esac
}

# Services of CTI profiles the current mode does not use, one per line:
# the other bundled platform(s), and cti-sync itself in mode none. The
# abuse.ch connectors without a key are handled by opencti_up.
cti_inactive_services() {
  [[ "$CTI_MODE" == "none" ]] && echo cti-sync
  if [[ "$CTI_MODE" != "opencti" ]]; then
    printf '%s\n' opencti-connector-threatfox opencti-connector-urlhaus \
      opencti-connector-mitre opencti-worker opencti \
      opencti-minio opencti-rabbitmq opencti-redis opencti-search
  fi
  if [[ "$CTI_MODE" != "yeti" ]]; then
    printf '%s\n' yeti-frontend yeti-tasks yeti-api yeti-redis yeti-arangodb
  fi
  return 0
}

# After a mode switch, stop and remove the containers the new mode no longer
# uses. Named volumes are kept, so switching back resumes where it left off.
# Only containers that exist are touched, so a fresh deploy is a no-op.
cti_prune_inactive() {
  local -a present=()
  local svc
  while IFS= read -r svc; do
    # container_name equals the service name for every CTI service.
    if "${RUNTIME[@]}" inspect --type container "$svc" >/dev/null 2>&1; then
      present+=("$svc")
    fi
  done < <(cti_inactive_services)
  (( ${#present[@]} > 0 )) || return 0
  step "Removing CTI services this mode no longer uses (volumes kept)"
  "${COMPOSE[@]}" --profile cti --profile opencti --profile opencti-abusech --profile yeti \
    rm -sf "${present[@]}" \
    || die "could not remove ${present[*]}"
  log "removed ${present[*]}"
}

# Bundled OpenCTI: the platform (which pulls in its OpenSearch, Redis, RabbitMQ
# and MinIO), then the worker and connectors once the platform is healthy.
opencti_up() {
  install_bundled_token "OpenCTI admin token" "$OPENCTI_ADMIN_TOKEN"
  "${COMPOSE[@]}" up -d opencti
  wait_healthy opencti 300
  local -a svcs=(opencti-worker opencti-connector-mitre)
  if [[ -n "$ABUSECH_AUTH_KEY" ]]; then
    svcs+=(opencti-connector-threatfox opencti-connector-urlhaus)
  else
    # The key was removed: drop the abuse.ch connectors if they are running.
    "${COMPOSE[@]}" --profile opencti-abusech rm -sf \
      opencti-connector-threatfox opencti-connector-urlhaus >/dev/null 2>&1 || true
    dim "abuse.ch feeds (ThreatFox, URLhaus) need an Auth-Key: --cti-feed-key KEY"
  fi
  "${COMPOSE[@]}" up -d "${svcs[@]}"
}

# Bundled YETI: ArangoDB and Redis come up with the API; the task worker and
# the frontend follow once it is healthy. The API key is minted only when
# secrets/cti_token does not already hold a key this YETI accepts.
yeti_up() {
  "${COMPOSE[@]}" up -d yeti-api
  wait_healthy yeti-api 180
  if yeti_token_valid; then
    log "secrets/cti_token already holds a valid YETI API key"
  else
    yeti_mint_token
  fi
  "${COMPOSE[@]}" up -d yeti-tasks yeti-frontend
  wait_healthy yeti-frontend 60
}

# True when secrets/cti_token exists and YETI exchanges it for an access token.
# A token another platform left behind (e.g. after switching from opencti), or
# a key from a wiped YETI, is rejected with 401 and gets replaced. The check
# runs in yeti-api's network namespace and reads the file in the container, so
# the key never reaches the host's argv or terminal.
yeti_token_valid() {
  [[ -f "$SECRETS_DIR/cti_token" ]] || return 1
  local cid code
  cid="$("${COMPOSE[@]}" ps -q yeti-api)"
  [[ -n "$cid" ]] || die "yeti-api is not running"
  # The script is single-quoted on purpose: it expands inside the container.
  # shellcheck disable=SC2016
  code="$("${RUNTIME[@]}" run --rm -u 0 --network "container:$cid" \
    -v "$SECRETS_DIR:/secrets${MOUNT_OPT:-}" "$ES_IMAGE" sh -c '
      umask 077
      printf "x-yeti-apikey: %s\n" "$(cat /secrets/cti_token)" > /tmp/h
      curl -s -o /dev/null -w "%{http_code}" -X POST -H @/tmp/h \
        http://127.0.0.1:8000/api/v2/auth/api-token' || true)"
  case "$code" in
    200)     return 0 ;;
    401|403) log "secrets/cti_token is not a key this YETI accepts; minting a new one"
             return 1 ;;
    *)       die "could not check secrets/cti_token against YETI (HTTP ${code:-none})" ;;
  esac
}

# Creates the YETI admin (YETI_ADMIN_PASSWORD) and mints its API key, as
# YETI's `yetictl create-user --admin` does, then installs the key as
# secrets/cti_token. If the admin already exists (its token file was lost), its
# "default" key is re-issued instead, which revokes the old one. Python reads
# the password from its environment, so no secret is ever a command-line
# argument (container processes show up in the host's process table); errors
# print a fixed message and the exception type only. The output holds the key,
# so it is captured, never printed.
yeti_mint_token() {
  local cid out key
  cid="$("${COMPOSE[@]}" ps -q yeti-api)"
  [[ -n "$cid" ]] || die "yeti-api is not running"
  out="$(YETI_ADMIN_PW="$YETI_ADMIN_PASSWORD" "${RUNTIME[@]}" exec -e YETI_ADMIN_PW "$cid" \
    uv run python -c '
import os, sys
try:
    from core.schemas import rbac
    from core.schemas.user import UserSensitive
    user = UserSensitive.find(username="admin")
    if user:
        print("re-issuing the API key of existing YETI user admin", file=sys.stderr)
    else:
        user = UserSensitive(username="admin", admin=True)
        user.set_password(os.environ.pop("YETI_ADMIN_PW"))
        user = user.save()
        rbac.assign_default_groups(user)
    print("API key: admin:" + user.create_api_key("default"))
except Exception as e:
    print("YETI admin/API key creation failed: " + type(e).__name__, file=sys.stderr)
    sys.exit(1)' 2>&1 || true)"
  if [[ "$out" != *"API key: admin:"* ]]; then
    printf '%s\n' "$out" | tail -n 5 >&2
    die "could not create the YETI admin user and API key"
  fi
  if [[ "$out" == *"re-issuing the API key"* ]]; then
    log "YETI user admin exists; re-issued its API key"
  fi
  key="${out##*API key: admin:}"
  key="${key%%[[:space:]]*}"
  [[ "$key" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] \
    || die "YETI did not return an API key in the expected form"
  install_bundled_token "YETI API key" "$key"
}

# Warning only: a bundled platform wants several GiB on top of the lab
# (OpenCTI >= 8 GiB, YETI >= 4 GiB). Skipped when the platform already runs,
# since it then owns that memory.
cti_memory_check() {
  [[ -r /proc/meminfo ]] || return 0
  local svc name want_gib
  case "$CTI_MODE" in
    opencti) svc=opencti;  name=OpenCTI; want_gib=8 ;;
    yeti)    svc=yeti-api; name=YETI;    want_gib=4 ;;
    *)       return 0 ;;
  esac
  if [[ -n "$("${COMPOSE[@]}" ps -q "$svc" 2>/dev/null || true)" ]]; then
    return 0
  fi
  local avail_kb
  avail_kb="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
  if [[ -n "$avail_kb" ]] && (( avail_kb < want_gib * 1024 * 1024 )); then
    warn "MemAvailable is $(( avail_kb / 1024 )) MiB; bundled ${name} wants >= ${want_gib} GiB free."
    dim "It may start slowly or be OOM-killed. Consider --cti external instead."
  fi
}

# ------------------------------------------------------------- 5. bring-up --
wait_healthy() {
  local svc="$1" tries="${2:-90}" i status cid
  printf '    waiting for %s ' "$svc"
  for ((i=0; i<tries; i++)); do
    cid="$("${COMPOSE[@]}" ps -q "$svc" 2>/dev/null || true)"
    if [[ -n "$cid" ]]; then
      status="$("${RUNTIME[@]}" inspect \
        --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
        "$cid" 2>/dev/null \
        || "${RUNTIME[@]}" inspect --format '{{.State.Healthcheck.Status}}' "$cid" 2>/dev/null \
        || echo starting)"
      case "$status" in
        healthy|running) printf ' %sok%s\n' "$c_grn" "$c_off"; return 0 ;;
        exited|dead) printf '\n'; "${COMPOSE[@]}" logs --tail 40 "$svc"; die "$svc exited" ;;
      esac
    fi
    printf '.'; sleep 2
  done
  printf '\n'; "${COMPOSE[@]}" logs --tail 60 "$svc"
  die "$svc did not become healthy in time"
}

# ---------------------------------------------------------- 6. provisioning --
# Calls the ES API from inside es01, so the CA and hostname always line up and
# the password never lands in the host's process table.
es_api() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    printf '%s' "$body" | "${COMPOSE[@]}" exec -T -e EP="$ELASTIC_PASSWORD" es01 sh -c \
      "curl -sS -X $method --cacert config/certs/ca/ca.crt -u \"elastic:\$EP\" \
       -H 'Content-Type: application/json' --data-binary @- 'https://localhost:9200$path'"
  else
    "${COMPOSE[@]}" exec -T -e EP="$ELASTIC_PASSWORD" es01 sh -c \
      "curl -sS -X $method --cacert config/certs/ca/ca.crt -u \"elastic:\$EP\" \
       'https://localhost:9200$path'"
  fi
}

# Same idea for Kibana: curl runs in es01 (which holds the CA) against
# https://kibana:5601. /api/kibana/settings is an internal API in 9.x, so it
# wants the x-elastic-internal-origin header; POSTs also need kbn-xsrf.
kibana_api() {
  local method="$1" path="$2" body="${3:-}"
  local hdrs="-H 'x-elastic-internal-origin: Kibana' -H 'kbn-xsrf: deploy.sh'"
  if [[ -n "$body" ]]; then
    printf '%s' "$body" | "${COMPOSE[@]}" exec -T -e EP="$ELASTIC_PASSWORD" es01 sh -c \
      "curl -sS -X $method --cacert config/certs/ca/ca.crt -u \"elastic:\$EP\" $hdrs \
       -H 'Content-Type: application/json' --data-binary @- 'https://kibana:5601$path'"
  else
    "${COMPOSE[@]}" exec -T -e EP="$ELASTIC_PASSWORD" es01 sh -c \
      "curl -sS -X $method --cacert config/certs/ca/ca.crt -u \"elastic:\$EP\" $hdrs \
       'https://kibana:5601$path'"
  fi
}

# Adds ti-indicators to Kibana's securitySolution:defaultThreatIndex, keeping
# whatever is there (Kibana's default, logs-ti_*, when nothing is set). Never
# adds a duplicate. Index patterns hold no quotes or brackets, so the array is
# picked out of the JSON with grep rather than adding a jq dependency.
kibana_threat_index() {
  local key="securitySolution:defaultThreatIndex" resp="" arr i
  local -a cur=()
  for ((i=0; i<15; i++)); do
    resp="$(kibana_api GET /api/kibana/settings 2>/dev/null || true)"
    [[ "$resp" == *'"settings"'* ]] && break
    sleep 2
  done
  if [[ "$resp" != *'"settings"'* ]]; then
    warn "could not read Kibana advanced settings; add ti-indicators to"
    dim "Stack Management > Advanced Settings > ${key} by hand"
    return 0
  fi
  arr="$(printf '%s' "$resp" | tr -d '\n' \
    | grep -o "\"${key}\":{[^}]*\"userValue\":\[[^]]*\]" || true)"
  if [[ -n "$arr" ]]; then
    arr="${arr##*\"userValue\":}"
    mapfile -t cur < <(printf '%s' "$arr" | grep -o '"[^"]*"' | tr -d '"')
  else
    cur=("logs-ti_*")
  fi
  local v
  for v in "${cur[@]}"; do
    if [[ "$v" == "ti-indicators" ]]; then
      log "Kibana ${key} already includes ti-indicators"
      return 0
    fi
  done
  cur+=("ti-indicators")
  local json="" sep=""
  for v in "${cur[@]}"; do json+="${sep}\"$(json_escape "$v")\""; sep=","; done
  resp="$(kibana_api POST /api/kibana/settings "{\"changes\":{\"${key}\":[${json}]}}" || true)"
  if [[ "$resp" == *'"settings"'* ]] && [[ "$resp" == *'ti-indicators'* ]]; then
    log "Kibana ${key} = [${json}]"
  else
    warn "could not update Kibana ${key}:"
    dim "$resp"
  fi
}

check_response() {
  local what="$1" resp="$2"
  if printf '%s' "$resp" | grep -q '"error"'; then
    warn "$what failed:"
    dim "$resp"
    return 1
  fi
  log "$what ok"
}

provision() {
  step "Provisioning roles, users and API keys"

  local esc_kib esc_fl esc_tf
  esc_kib="$(json_escape "$KIBANA_PASSWORD")"
  esc_fl="$(json_escape "$FLUENTD_PASSWORD")"
  esc_tf="$(json_escape "$TERRAFORM_PASSWORD")"

  # -- kibana_system: must be set before Kibana starts ----------------------
  check_response "kibana_system password" \
    "$(es_api POST /_security/user/kibana_system/_password "{\"password\":\"${esc_kib}\"}")" || true

  # -- Fluentd writer -------------------------------------------------------
  # Terraform owns templates and ILM, so this role only gets auto_configure
  # plus write. It cannot manage index templates.
  check_response "role fluentd_writer" "$(es_api PUT /_security/role/fluentd_writer '{
    "cluster": ["monitor"],
    "indices": [{
      "names": ["fluentd-*", "logs-*"],
      "privileges": ["auto_configure","create_index","create_doc","write","view_index_metadata"]
    }]
  }')" || true

  check_response "user fluentd" "$(es_api PUT /_security/user/fluentd "{
    \"password\": \"${esc_fl}\",
    \"roles\": [\"fluentd_writer\"],
    \"full_name\": \"Fluentd log shipper\"
  }")" || true

  # -- Terraform / Detection-as-Code ---------------------------------------
  check_response "role dac_terraform" "$(es_api PUT /_security/role/dac_terraform '{
    "cluster": ["monitor","manage_index_templates","manage_ilm","manage_pipeline","manage_transform","manage_enrich"],
    "indices": [{
      "names": [".alerts-security*",".siem-signals-*",".lists-*",".items-*","logs-*","fluentd-*","ti-*"],
      "privileges": ["all"]
    }],
    "applications": [{
      "application": "kibana-.kibana",
      "privileges": ["feature_siem.all","feature_savedObjectsManagement.all","feature_actions.all"],
      "resources": ["*"]
    }]
  }')" || true

  check_response "user terraform" "$(es_api PUT /_security/user/terraform "{
    \"password\": \"${esc_tf}\",
    \"roles\": [\"dac_terraform\"],
    \"full_name\": \"Terraform detection-as-code\"
  }")" || true

  if [[ "$CTI_MODE" != "none" ]]; then
    provision_cti_sync
  fi

  provision_api_key
  write_outputs
}

# -- CTI sync: writes ti-* and executes enrich policies ---------------------
# No auto_configure/create_index: Terraform owns the ti-indicators index.
provision_cti_sync() {
  local esc_cti
  esc_cti="$(json_escape "$CTI_SYNC_PASSWORD")"

  check_response "role cti_sync" "$(es_api PUT /_security/role/cti_sync '{
    "cluster": ["monitor","manage_enrich"],
    "indices": [{
      "names": ["ti-*"],
      "privileges": ["create_doc","index","write","delete","read","view_index_metadata"]
    }]
  }')" || true

  check_response "user cti_sync" "$(es_api PUT /_security/user/cti_sync "{
    \"password\": \"${esc_cti}\",
    \"roles\": [\"cti_sync\"],
    \"full_name\": \"CTI indicator sync\"
  }")" || true
}

provision_api_key() {
  local keyfile="$OUT_DIR/terraform/api_key"
  mkdir -p "$OUT_DIR/terraform"

  if [[ -f "$keyfile" && "$ROTATE_KEYS" != "yes" ]]; then
    TF_API_KEY="$(cat "$keyfile")"
    log "reusing existing Terraform API key (--rotate-keys to re-issue)"
    return
  fi

  if [[ "$ROTATE_KEYS" == "yes" ]]; then
    es_api DELETE /_security/api_key '{"name":"terraform-dac"}' >/dev/null || true
    log "invalidated previous terraform-dac keys"
  fi

  local resp
  resp="$(es_api POST /_security/api_key '{
    "name": "terraform-dac",
    "role_descriptors": {
      "dac_terraform": {
        "cluster": ["monitor","manage_index_templates","manage_ilm","manage_pipeline","manage_transform","manage_enrich"],
        "indices": [{
          "names": [".alerts-security*",".siem-signals-*",".lists-*",".items-*","logs-*","fluentd-*","ti-*"],
          "privileges": ["all"]
        }]
      }
    },
    "metadata": {"managed_by":"deploy.sh","purpose":"detection-as-code"}
  }')"

  # "encoded" is the base64 id:api_key the Terraform provider expects.
  TF_API_KEY="$(printf '%s' "$resp" | sed -n 's/.*"encoded":"\([^"]*\)".*/\1/p')"
  if [[ -z "$TF_API_KEY" ]]; then
    warn "could not create Terraform API key:"
    dim "$resp"
    TF_API_KEY="<creation-failed>"
    return
  fi

  umask 077
  printf '%s' "$TF_API_KEY" > "$keyfile"
  chmod 600 "$keyfile"
  log "issued Terraform API key (shown once, saved to out/terraform/api_key)"
}

# --------------------------------------------------------------- 7. outputs --
write_outputs() {
  umask 077
  mkdir -p "$OUT_DIR/terraform" "$OUT_DIR/fluentd"

  cp "$CERTS_DIR/ca/ca.crt" "$OUT_DIR/fluentd/ca.crt"
  chmod 644 "$OUT_DIR/fluentd/ca.crt"

  cat > "$OUT_DIR/terraform/provider.tf" <<'EOF'
# Starting point for Detection-as-Code with the elastic/elasticstack provider.
# Values come from secrets.auto.tfvars, which deploy.sh regenerates.
#
# Note: the Kibana provider block is what drives detection rules, and it
# authenticates with username/password rather than an API key. The API key is
# used for the Elasticsearch block (index templates, ILM, ingest pipelines).

terraform {
  required_providers {
    elasticstack = {
      source  = "elastic/elasticstack"
      version = "~> 0.11"
    }
  }
}

variable "es_endpoint" { type = string }
variable "kibana_endpoint" { type = string }
variable "ca_file" { type = string }

variable "es_api_key" {
  type      = string
  sensitive = true
}

variable "kibana_username" { type = string }

variable "kibana_password" {
  type      = string
  sensitive = true
}

provider "elasticstack" {
  elasticsearch {
    endpoints = [var.es_endpoint]
    api_key   = var.es_api_key
    ca_file   = var.ca_file
  }

  kibana {
    endpoints = [var.kibana_endpoint]
    username  = var.kibana_username
    password  = var.kibana_password
    # Kibana's certificate is signed by the lab's self-signed CA.
    ca_certs  = [var.ca_file]
  }
}

# Example detection rule, delete once you have your own.
# resource "elasticstack_kibana_security_detection_rule" "example" {
#   name        = "Example - suspicious process"
#   type        = "query"
#   query       = "process.name : \"whoami\""
#   index       = ["logs-*", "fluentd-*"]
#   language    = "kuery"
#   enabled     = false
#   severity    = "low"
#   risk_score  = 21
#   description = "Managed by Terraform"
#   interval    = "5m"
#   from        = "now-6m"
# }
EOF
  chmod 644 "$OUT_DIR/terraform/provider.tf"

  cat > "$OUT_DIR/terraform/secrets.auto.tfvars" <<EOF
# Generated by deploy.sh. Contains secrets - do not commit.
es_endpoint     = "https://localhost:${ES_PORT}"
kibana_endpoint = "https://localhost:${KIBANA_PORT}"
ca_file         = "${CERTS_DIR}/ca/ca.crt"
es_api_key      = "${TF_API_KEY:-}"
kibana_username = "terraform"
kibana_password = "${TERRAFORM_PASSWORD}"
EOF
  chmod 600 "$OUT_DIR/terraform/secrets.auto.tfvars"

  cat > "$OUT_DIR/fluentd/forward-client.conf" <<EOF
# Drop this on any host that should ship logs into this stack.
# It forwards to the fluentd container, which does the TLS + auth to ES.
<match **>
  @type forward
  <server>
    host YOUR_DOCKER_HOST
    port ${FLUENTD_PORT}
  </server>
  <buffer>
    @type file
    path /var/log/fluent/forward-buffer
    flush_interval 5s
    retry_forever true
  </buffer>
</match>

# Alternatively, point a container's log driver straight at it:
#   "${RUNTIME[@]}" run --log-driver=fluentd \\
#     --log-opt fluentd-address=YOUR_DOCKER_HOST:${FLUENTD_PORT} \\
#     --log-opt tag=fluentd.myapp  myimage
EOF
  chmod 644 "$OUT_DIR/fluentd/forward-client.conf"

  local cti_block=""
  if [[ "$CTI_MODE" != "none" ]]; then
    cti_block="
CTI
  mode            ${CTI_MODE}
  platform        ${CTI_TYPE}
  url             ${CTI_URL}
  cti_sync        ${CTI_SYNC_PASSWORD}     (role: cti_sync)
"
    if [[ "$CTI_MODE" == "opencti" ]]; then
      cti_block+="
OpenCTI (bundled ${OPENCTI_VERSION})
  url             http://127.0.0.1:8080
  email           ${OPENCTI_ADMIN_EMAIL}
  password        ${OPENCTI_ADMIN_PASSWORD}
  api token       secrets/cti_token (also OPENCTI_ADMIN_TOKEN in .env)
  abuse.ch feeds  $([[ -n "$ABUSECH_AUTH_KEY" ]] && echo on || echo 'off (needs --cti-feed-key)')
"
    elif [[ "$CTI_MODE" == "yeti" ]]; then
      cti_block+="
YETI (bundled ${YETI_VERSION}, ArangoDB ${YETI_ARANGO_VERSION})
  url             http://127.0.0.1:8081
  user            admin
  password        ${YETI_ADMIN_PASSWORD}
  api key         secrets/cti_token
"
    fi
  fi

  cat > "$OUT_DIR/credentials.txt" <<EOF
Elastic single-node stack - generated $(date -u +%Y-%m-%dT%H:%M:%SZ)

Endpoints
  Elasticsearch   https://localhost:${ES_PORT}
  Kibana          https://localhost:${KIBANA_PORT}
  Fluentd forward tcp://localhost:${FLUENTD_PORT}
  CA certificate  ${CERTS_DIR}/ca/ca.crt

Accounts
  elastic         ${ELASTIC_PASSWORD}
  kibana_system   ${KIBANA_PASSWORD}
  terraform       ${TERRAFORM_PASSWORD}     (role: dac_terraform)
  fluentd         ${FLUENTD_PASSWORD}     (role: fluentd_writer)

Terraform API key (Elasticsearch provider block)
  ${TF_API_KEY:-<not issued>}
${cti_block}
Quick check
  curl --cacert ${CERTS_DIR}/ca/ca.crt -u elastic:'${ELASTIC_PASSWORD}' \\
    https://localhost:${ES_PORT}/_cluster/health?pretty
EOF
  chmod 600 "$OUT_DIR/credentials.txt"
  log "wrote out/credentials.txt, out/terraform/, out/fluentd/"
}

# ------------------------------------------------------------- subcommands --
do_up() {
  preflight
  write_overrides
  load_config
  cti_memory_check
  write_env

  step "Issuing certificates"
  gen_certs

  step "Building keystores"
  gen_keystores
  install_cti_token

  step "Starting Elasticsearch"
  "${COMPOSE[@]}" up -d es01
  wait_healthy es01 120

  provision

  step "Starting Kibana and Fluentd"
  "${COMPOSE[@]}" up -d kibana fluentd
  wait_healthy kibana 150

  cti_prune_inactive

  if [[ "$CTI_MODE" != "none" ]]; then
    step "Starting CTI sync (${CTI_MODE})"
    kibana_threat_index
    cti_bundled_up
    local -a recreate=()
    if [[ "$CTI_TOKEN_CHANGED" == "yes" ]]; then
      recreate=(--force-recreate)
    fi
    "${COMPOSE[@]}" up -d --build "${recreate[@]}" cti-sync
  fi

  step "Done"
  printf '  Kibana         %shttps://localhost:%s%s\n' "$c_grn" "$KIBANA_PORT" "$c_off"
  printf '  Elasticsearch  %shttps://localhost:%s%s\n' "$c_grn" "$ES_PORT" "$c_off"
  printf '  elastic / %s\n' "$ELASTIC_PASSWORD"
  if [[ "$CTI_MODE" == "opencti" ]]; then
    printf '  OpenCTI        %shttp://127.0.0.1:8080%s\n' "$c_grn" "$c_off"
  elif [[ "$CTI_MODE" == "yeti" ]]; then
    printf '  YETI           %shttp://127.0.0.1:8081%s\n' "$c_grn" "$c_off"
  fi
  dim "The CA is self-signed, so your browser will warn on first visit."
  dim "Full credentials: ./out/credentials.txt"
}

do_status() {
  load_config
  "${COMPOSE[@]}" ps
  printf '\n'
  if "${COMPOSE[@]}" exec -T -e EP="$ELASTIC_PASSWORD" es01 sh -c \
      "curl -sS --cacert config/certs/ca/ca.crt -u \"elastic:\$EP\" \
       'https://localhost:9200/_cluster/health?pretty'" 2>/dev/null; then :; else
    warn "Elasticsearch is not answering"
  fi
}

do_creds() {
  load_config
  [[ -f "$OUT_DIR/credentials.txt" ]] || die "no credentials yet, run: ./deploy.sh up"
  cat "$OUT_DIR/credentials.txt"
}

do_clean() {
  if [[ "$ASSUME_YES" != "yes" ]]; then
    warn "This destroys containers, volumes, certificates, keystores and all"
    warn "generated credentials, including the Terraform API key."
    read -r -p "Type 'destroy' to confirm: " reply
    [[ "$reply" == "destroy" ]] || die "aborted"
  fi
  # Every CTI profile, whatever the mode, so their containers and volumes go too.
  "${COMPOSE[@]}" --profile cti --profile opencti --profile opencti-abusech --profile yeti down -v --remove-orphans || true
  # Files chowned to uid 1000 inside a rootless container land on the host as
  # a subuid the invoking user cannot unlink, so unshare the namespace first.
  rm -f "$SCRIPT_DIR/compose.override.yml"
  if [[ "${RUNTIME[0]}" == "podman" ]] && podman unshare true 2>/dev/null; then
    podman unshare rm -rf "$CERTS_DIR" "$SECRETS_DIR" "$OUT_DIR" || true
  fi
  rm -rf "$CERTS_DIR" "$SECRETS_DIR" "$OUT_DIR" "$ENV_FILE" 2>/dev/null \
    || "${RUNTIME[@]}" run --rm -u 0 -v "$SCRIPT_DIR:/w${MOUNT_OPT:-}" alpine:3 \
       sh -c 'rm -rf /w/certs /w/secrets /w/out /w/.env'
  log "clean"
}

do_cti_seed() {
  [[ -n "${OPT_MOCKER_ORG:-}" ]] || die "cti-seed needs --mocker-org PATH"
  [[ -f "$OPT_MOCKER_ORG" && -r "$OPT_MOCKER_ORG" ]] \
    || die "--mocker-org $OPT_MOCKER_ORG is not a readable file (mocker's org.yaml)"
  require_env
  local org
  org="$(realpath "$OPT_MOCKER_ORG")"
  [[ "$org" != *[:,]* ]] || die "--mocker-org path cannot contain ':' or ',' (bind-mount syntax)"
  detect_engine; detect_rootless; detect_selinux; write_overrides; load_config
  [[ "$CTI_MODE" != "none" ]] \
    || die "CTI is off -- run './deploy.sh up --cti opencti|yeti|external' first"
  [[ -f "$SECRETS_DIR/cti_token" ]] || die "no secrets/cti_token -- run './deploy.sh up' first"
  step "Seeding ${CTI_TYPE} (${CTI_URL}) from ${org}"
  # One-shot cti-sync container, so the compose profiles and overrides apply;
  # --no-deps because seeding talks to the platform only, not Elasticsearch.
  "${COMPOSE[@]}" run --rm -T --no-deps \
    -v "${org}:/seed/org.yaml:ro${SELINUX_LABEL}" \
    cti-sync seed --mocker-org /seed/org.yaml
}

case "$CMD" in
  up)        do_up ;;
  provision) require_env; preflight; write_overrides; load_config; write_env; provision ;;
  status)    require_env; detect_engine; detect_rootless; write_overrides; do_status ;;
  creds)     require_env; do_creds ;;
  clean)     detect_engine; detect_selinux; do_clean ;;
  cti-seed)  do_cti_seed ;;
esac
