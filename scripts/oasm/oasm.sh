#!/usr/bin/env bash
# Eye Horus - bring up a local OASM (open-asm) and wire it into Eye Horus.
#
# This clones the open-source OASM platform, generates its environment files
# with fresh random secrets, starts it with Docker Compose, creates a first
# admin, a workspace and a scoped API key, and writes an env file that Eye
# Horus reads (EYE_HORUS_OASM_URL / EYE_HORUS_OASM_KEY).
#
# Eye Horus never runs a security scan itself. OASM's own worker runs the
# scanners (nmap, naabu, nuclei, ...) in their own containers; this script
# only operates Docker and Git infrastructure on a machine you control, and
# Eye Horus reads the results back over OASM's REST API.
#
# Usage:
#   oasm.sh up         Clone if needed, start OASM, bootstrap, write env file
#   oasm.sh status     Show containers, health and where the env file is
#   oasm.sh key        Mint a fresh API key and rewrite the env file
#   oasm.sh env        Print the path of the env file to source
#   oasm.sh down       Stop OASM (keeps data volumes)
#   oasm.sh down --purge   Stop OASM and delete its data volumes
#
# Environment overrides:
#   EYE_HORUS_OASM_HOME   State dir (default ~/.local/share/eye-horus/oasm)
#   OASM_REPO             Git URL (default the public open-asm repository)
#   OASM_REF              Git ref to check out (default a pinned commit)
#   OASM_PORT             Console/API port (default 6276)
#   OASM_CONSOLE_PORT     Web console port (default 3000)
#   OASM_KEY_PRESET       read | write (default write, so Eye Horus can send)
set -euo pipefail

OASM_REPO="${OASM_REPO:-https://github.com/oasm-platform/open-asm.git}"
OASM_REF="${OASM_REF:-9f9482c}"
OASM_PORT="${OASM_PORT:-6276}"
OASM_CONSOLE_PORT="${OASM_CONSOLE_PORT:-3000}"
OASM_KEY_PRESET="${OASM_KEY_PRESET:-write}"
HOME_DIR="${EYE_HORUS_OASM_HOME:-$HOME/.local/share/eye-horus/oasm}"
REPO_DIR="$HOME_DIR/open-asm"
STATE="$HOME_DIR/state.json"
ENV_FILE="$HOME_DIR/eye-horus-oasm.env"
API="http://localhost:${OASM_PORT}/api"

say()  { printf '\033[36m[oasm]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[oasm]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[oasm]\033[0m %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing '$1'. Install it first (on Kali: sudo apt install $2)."; }

compose() {
    if docker compose version >/dev/null 2>&1; then
        ( cd "$REPO_DIR" && docker compose "$@" )
    elif command -v docker-compose >/dev/null 2>&1; then
        ( cd "$REPO_DIR" && docker-compose "$@" )
    else
        die "Docker Compose not found. Install the docker compose plugin."
    fi
}

check_tools() {
    need docker docker.io
    need git git
    need python3 python3
    docker info >/dev/null 2>&1 || die "cannot talk to the Docker daemon. Start it (sudo systemctl start docker) and make sure your user is in the 'docker' group, or re-run with sudo."
}

clone_repo() {
    if [ -d "$REPO_DIR/.git" ]; then
        say "open-asm already cloned at $REPO_DIR"
    else
        say "cloning open-asm ($OASM_REF) into $REPO_DIR"
        mkdir -p "$HOME_DIR"
        git clone "$OASM_REPO" "$REPO_DIR"
    fi
    ( cd "$REPO_DIR" && git fetch --all --quiet 2>/dev/null || true; git checkout --quiet "$OASM_REF" 2>/dev/null ) \
        || warn "could not check out '$OASM_REF'; using whatever is checked out."
    [ -f "$REPO_DIR/docker-compose.yml" ] || [ -f "$REPO_DIR/docker-compose.yaml" ] \
        || die "no docker-compose file in $REPO_DIR; the upstream layout may have changed. Set OASM_REF to a known-good ref."
}

rand() { openssl rand -base64 32 2>/dev/null | tr -d '\n' || head -c 32 /dev/urandom | base64 | tr -d '\n'; }

# Generate the three .env files OASM expects, only if they are missing, so a
# re-run never rotates secrets under a running stack.
write_env_files() {
    local gid secret enc
    gid="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || echo 999)"
    secret="$(rand)"; enc="$(rand)"
    # Allow the console to be opened from the LAN as well as localhost.
    local origins="http://localhost:${OASM_CONSOLE_PORT},http://127.0.0.1:${OASM_CONSOLE_PORT}"
    local ip
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    [ -n "${ip:-}" ] && origins="$origins,http://${ip}:${OASM_CONSOLE_PORT}"

    if [ -f "$REPO_DIR/core-api/example.env" ] && [ ! -f "$REPO_DIR/core-api/.env" ]; then
        say "writing core-api/.env (fresh secrets)"
        {
            cat "$REPO_DIR/core-api/example.env"
            echo
            echo "BETTER_AUTH_SECRET=$secret"
            echo "ENCRYPTION_KEYS=$enc"
            echo "TRUSTED_ORIGINS=$origins"
            echo "WORKER_DOCKER_GID=$gid"
        } > "$REPO_DIR/core-api/.env"
    fi
    local sub
    for sub in console worker; do
        if [ -f "$REPO_DIR/$sub/example.env" ] && [ ! -f "$REPO_DIR/$sub/.env" ]; then
            say "writing $sub/.env"
            cp "$REPO_DIR/$sub/example.env" "$REPO_DIR/$sub/.env"
        fi
    done
    # A root .env is used by some compose setups for interpolation.
    if [ ! -f "$REPO_DIR/.env" ] && [ -f "$REPO_DIR/example.env" ]; then
        cp "$REPO_DIR/example.env" "$REPO_DIR/.env"
        printf '\nWORKER_DOCKER_GID=%s\n' "$gid" >> "$REPO_DIR/.env"
    fi
}

wait_health() {
    say "waiting for OASM to answer on $API/health ..."
    local i
    for i in $(seq 1 120); do
        if curl -fsS --noproxy '*' "$API/health" >/dev/null 2>&1; then
            say "OASM is up."
            return 0
        fi
        sleep 2
    done
    die "OASM did not become healthy in time. Check: $(basename "$0") status"
}

bootstrap() {
    say "bootstrapping admin, workspace and API key ..."
    OASM_API="$API" OASM_STATE="$STATE" OASM_ENV="$ENV_FILE" \
        OASM_PRESET="$OASM_KEY_PRESET" OASM_CONSOLE_PORT="$OASM_CONSOLE_PORT" \
        python3 -I "$HOME_DIR/bootstrap.py"
}

install_bootstrap() {
    mkdir -p "$HOME_DIR"
    # The bootstrap speaks OASM's REST API; keep it beside the state so a
    # packaged install and a source run behave the same.
    cat > "$HOME_DIR/bootstrap.py" <<'PY'
import json, os, sys, secrets, string, urllib.request, urllib.error, http.cookiejar

API = os.environ["OASM_API"].rstrip("/") + "/"
STATE = os.environ["OASM_STATE"]
ENVF = os.environ["OASM_ENV"]
PRESET = os.environ.get("OASM_PRESET", "write")
CONSOLE_PORT = os.environ.get("OASM_CONSOLE_PORT", "3000")

opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
)
BASE_HEADERS = {"Content-Type": "application/json",
                "Origin": "http://localhost:%s" % CONSOLE_PORT}


def call(method, path, body=None, headers=None, allow_fail=False):
    h = dict(BASE_HEADERS)
    if headers:
        h.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data, h, method=method)
    try:
        return json.loads(opener.open(req).read().decode() or "null")
    except urllib.error.HTTPError as e:
        text = e.read().decode()
        if allow_fail:
            return {"__error__": e.code, "__text__": text}
        sys.exit("OASM API %s %s -> %s %s" % (method, path, e.code, text[:300]))
    except ValueError:
        return None


def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_state(s):
    with open(STATE, "w") as f:
        json.dump(s, f, indent=2)
    os.chmod(STATE, 0o600)


def rand_password():
    aln = string.ascii_letters + string.digits
    return "Eh9!" + "".join(secrets.choice(aln) for _ in range(20))


state = load_state()

if not state.get("email"):
    state["email"] = "eye-horus@localhost"
    state["password"] = rand_password()
    res = call("POST", "admin/init",
               {"email": state["email"], "password": state["password"]},
               allow_fail=True)
    if isinstance(res, dict) and res.get("__error__"):
        sys.exit("This OASM already has an admin, but Eye Horus has no saved "
                 "login for it.\nUse your existing OASM admin to make an API "
                 "key and set EYE_HORUS_OASM_URL / EYE_HORUS_OASM_KEY by hand, "
                 "or run 'oasm.sh down --purge' to start a clean OASM.")
    save_state(state)
    print("[oasm] created first admin", state["email"])

call("POST", "auth/sign-in/email",
     {"email": state["email"], "password": state["password"]})

wid = state.get("workspaceId")
if not wid:
    ws = call("GET", "workspaces", allow_fail=True)
    items = ws.get("data") if isinstance(ws, dict) else ws
    if isinstance(items, list) and items:
        wid = items[0].get("id")
    if not wid:
        created = call("POST", "workspaces",
                       {"name": "Eye Horus", "description": "Local lab workspace"})
        wid = created.get("id") or created.get("workspace", {}).get("id")
    state["workspaceId"] = wid
    save_state(state)
print("[oasm] workspace", wid)

hdr = {"X-Workspace-Id": wid}
scopes = (["asset.read", "vulnerability.read", "vulnerability.write"]
          if PRESET == "write" else ["asset.read", "vulnerability.read"])
key = call("POST", "api-keys",
           {"name": "eye-horus", "scopes": scopes}, headers=hdr, allow_fail=True)
if isinstance(key, dict) and key.get("__error__"):
    key = call("POST", "api-keys",
               {"name": "eye-horus", "preset": PRESET}, headers=hdr)
token = key.get("token") if isinstance(key, dict) else None
if not token:
    sys.exit("OASM did not return an API token: %s" % str(key)[:200])
state["token"] = token
save_state(state)

with open(ENVF, "w") as f:
    f.write("# Source this to let Eye Horus read from your local OASM.\n")
    f.write("# Created by oasm.sh; keep it private (it holds an API key).\n")
    f.write('export EYE_HORUS_OASM_URL="%s"\n' % os.environ["OASM_API"][:-4].rstrip("/"))
    f.write('export EYE_HORUS_OASM_KEY="%s"\n' % token)
    f.write('# Set EYE_HORUS_OASM_ASSET to an internet-facing host already in\n')
    f.write('# OASM before using oasm-send; OASM rejects private addresses.\n')
    f.write('# export EYE_HORUS_OASM_ASSET="example.com"\n')
os.chmod(ENVF, 0o600)
print("[oasm] API key minted; env written to", ENVF)
PY
}

show_env() {
    [ -f "$ENV_FILE" ] || die "no env file yet. Run: $(basename "$0") up"
    printf '%s\n' "$ENV_FILE"
}

cmd_up() {
    check_tools
    clone_repo
    write_env_files
    install_bootstrap
    say "starting OASM with Docker Compose (this pulls images the first time) ..."
    compose up -d
    wait_health
    bootstrap
    echo
    say "OASM console:  http://localhost:${OASM_CONSOLE_PORT}"
    say "To let Eye Horus read OASM, run:"
    echo "    source \"$ENV_FILE\""
    say "Then, for example:  eye_horus --advisor suggest"
}

cmd_status() {
    if [ -d "$REPO_DIR/.git" ]; then
        compose ps || true
    else
        warn "OASM is not cloned yet."
    fi
    if curl -fsS --noproxy '*' "$API/health" >/dev/null 2>&1; then
        say "health: OK ($API/health)"
    else
        warn "health: not responding on $API/health"
    fi
    if [ -f "$ENV_FILE" ]; then
        say "env file: $ENV_FILE (source it to connect Eye Horus)"
    else
        warn "env file: none yet"
    fi
}

cmd_key() {
    curl -fsS --noproxy '*' "$API/health" >/dev/null 2>&1 || die "OASM is not running. Run: $(basename "$0") up"
    install_bootstrap
    bootstrap
}

cmd_down() {
    [ -d "$REPO_DIR/.git" ] || die "OASM is not cloned; nothing to stop."
    if [ "${1:-}" = "--purge" ]; then
        warn "stopping OASM and deleting its data volumes ..."
        compose down -v
    else
        say "stopping OASM (data volumes kept) ..."
        compose down
    fi
}

main() {
    case "${1:-}" in
        up)     cmd_up ;;
        status) cmd_status ;;
        key)    cmd_key ;;
        env)    show_env ;;
        down)   shift || true; cmd_down "${1:-}" ;;
        ""|-h|--help|help)
            sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'
            ;;
        *) die "unknown command '$1'. Try: $(basename "$0") --help" ;;
    esac
}

main "$@"
