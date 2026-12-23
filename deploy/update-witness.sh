#!/usr/bin/env bash
# PegBit Witness: the update helper.
#
# Moves one Witness service to a new version, safely, in one command:
#   1. finds the new version and pulls it
#   2. checks PegBit's signature on it (it refuses to go on if the check fails)
#   3. backs up the evidence volume
#   4. changes the version in your .env and restarts the service
#   5. checks health, and goes back to the old version by itself if anything is wrong
#   6. writes what it did to update-log.txt
#
# Run it from the folder that holds your docker-compose file and .env.
#
#   ./update-witness.sh --dry-run 1.6.0        show what it would do, change nothing
#   ./update-witness.sh 1.6.0                  update to 1.6.0
#   ./update-witness.sh latest                 update to the newest version
#   ./update-witness.sh --check                say whether a newer version exists
#
# Staging beside live (the usual two-service setup): do staging first.
#   ./update-witness.sh --file docker-compose.staging.yml --service witness-staging \
#       --var WITNESS_STAGING_DIGEST --pin digest --health http://127.0.0.1:7904/api/health 1.6.0
#
# Exit codes: 0 updated (or nothing to do) | 1 tried, failed, and went back | 2 refused, nothing changed

set -euo pipefail

IMAGE="${WITNESS_IMAGE:-ghcr.io/pegbitstudio/witness}"
IDENTITY_REGEX='^https://github.com/PegBitStudio/pegbit-witness/'
OIDC_ISSUER='https://token.actions.githubusercontent.com'
FEED_URL="${WITNESS_UPDATE_URL:-https://witness.pegbitstudio.com/releases.json}"
COSIGN_IMAGE="${WITNESS_COSIGN_IMAGE:-gcr.io/projectsigstore/cosign:v2.4.1}"

SERVICE="witness"
COMPOSE_FILE="docker-compose.yml"
ENV_FILE=".env"
VAR="WITNESS_VERSION"
PIN="version"
HEALTH="http://127.0.0.1:3001/api/health"
BACKUP_DIR="./backups"
VOLUME=""
WAIT=90
POLL="${WITNESS_UPDATE_POLL:-3}"
ASSUME_YES=0
DRY=0
SKIP_VERIFY=0
CHECK_ONLY=0
TARGET=""
LOG_FILE="update-log.txt"

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
refuse() { printf '\nNothing was changed. %s\n' "$*" >&2; exit 2; }

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
  cat <<'EOF'

Options:
  --service NAME     the docker compose service to update        (default: witness)
  --file FILE        the compose file                            (default: docker-compose.yml)
  --env-file FILE    the file that holds the version             (default: .env)
  --var NAME         the setting in that file                    (default: WITNESS_VERSION)
  --pin version|digest   write the version number, or the exact image fingerprint (default: version)
  --health URL       the health address                          (default: http://127.0.0.1:3001/api/health)
  --backup-dir DIR   where the evidence backup goes              (default: ./backups)
  --volume NAME      the evidence volume (found automatically from the running service)
  --wait SECONDS     how long to wait for health                 (default: 90)
  --yes              do not ask before changing anything
  --dry-run          show the plan and change nothing
  --check            only say whether a newer version exists
  --skip-verify      do NOT check the signature (not recommended)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --service)     SERVICE="${2:?--service needs a name}"; shift 2 ;;
    --file)        COMPOSE_FILE="${2:?--file needs a file}"; shift 2 ;;
    --env-file)    ENV_FILE="${2:?--env-file needs a file}"; shift 2 ;;
    --var)         VAR="${2:?--var needs a name}"; shift 2 ;;
    --pin)         PIN="${2:?--pin needs version or digest}"; shift 2 ;;
    --health)      HEALTH="${2:?--health needs an address}"; shift 2 ;;
    --backup-dir)  BACKUP_DIR="${2:?--backup-dir needs a folder}"; shift 2 ;;
    --volume)      VOLUME="${2:?--volume needs a name}"; shift 2 ;;
    --wait)        WAIT="${2:?--wait needs seconds}"; shift 2 ;;
    --yes|-y)      ASSUME_YES=1; shift ;;
    --dry-run)     DRY=1; shift ;;
    --check)       CHECK_ONLY=1; shift ;;
    --skip-verify) SKIP_VERIFY=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    -*)            refuse "I do not know the option $1. Run with --help." ;;
    *)             TARGET="$1"; shift ;;
  esac
done

case "$PIN" in version|digest) ;; *) refuse "--pin must be version or digest." ;; esac
case "$WAIT" in ''|*[!0-9]*) refuse "--wait must be a number of seconds." ;; esac

compose() { docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" "$@"; }

http_get() {
  if command -v curl >/dev/null 2>&1; then curl -fsS -m 10 "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -T 10 -O - "$1"
  else return 127; fi
}

newest_in_feed() {
  http_get "$FEED_URL" | grep -o '"version": *"[0-9]*\.[0-9]*\.[0-9]*"' | sed 's/.*"\([0-9.]*\)"$/\1/' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1
}

env_value() { # the value of $VAR in the env file, or empty
  awk -v k="$VAR" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2) } END { print v }' "$ENV_FILE"
}

set_env_value() { # $1 = new value. Rewrites the file in place so its owner and permissions stay.
  local tmp; tmp="$(mktemp)"
  awk -v k="$VAR" -v v="$1" 'index($0, k "=") == 1 { print k "=" v; next } { print }' "$ENV_FILE" > "$tmp"
  cat "$tmp" > "$ENV_FILE"
  rm -f "$tmp"
}

wait_healthy() { # 0 when the health address says ok within $WAIT seconds
  local waited=0
  while [ "$waited" -lt "$WAIT" ]; do
    if http_get "$HEALTH" 2>/dev/null | grep -q '"ok" *: *true'; then return 0; fi
    sleep "$POLL"
    waited=$((waited + 3))
  done
  return 1
}

log_result() { # $1 = result
  printf '%s | service=%s | from=%s | to=%s | digest=%s | backup=%s | %s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SERVICE" "${CURRENT:-unknown}" "$TARGET" "${DIGEST:-none}" "${BACKUP_FILE:-none}" "$1" >> "$LOG_FILE" 2>/dev/null || true
}

# ── 0. What is installed, what is new ───────────────────────────────────────
command -v docker >/dev/null 2>&1 || refuse "Docker is not installed here, or it is not on the PATH."
docker compose version >/dev/null 2>&1 || refuse "'docker compose' is not available. Install the Docker Compose plugin."
[ -f "$COMPOSE_FILE" ] || refuse "I cannot find $COMPOSE_FILE. Run this from the folder that holds it, or use --file."
[ -f "$ENV_FILE" ] || refuse "I cannot find $ENV_FILE. Run this from the folder that holds it, or use --env-file."
grep -q "^${VAR}=" "$ENV_FILE" || refuse "$ENV_FILE has no line starting ${VAR}=. Use --var to name the setting that holds the version."

CURRENT_RAW="$(env_value)"
CURRENT="$CURRENT_RAW"
case "$CURRENT_RAW" in sha256:*) CURRENT="image ${CURRENT_RAW:0:19}..." ;; esac

if [ "$CHECK_ONLY" = 1 ] || [ "$TARGET" = "latest" ] || [ -z "$TARGET" ]; then
  LATEST="$(newest_in_feed || true)"
  if [ "$CHECK_ONLY" = 1 ]; then
    [ -n "$LATEST" ] || refuse "I could not read the list of releases at $FEED_URL."
    say "You run:  $CURRENT"
    say "Newest:   $LATEST"
    if [ "$CURRENT_RAW" = "$LATEST" ]; then say "You are up to date."; else say "Update with:  $0 $LATEST"; fi
    exit 0
  fi
  if [ "$TARGET" = "latest" ]; then
    [ -n "$LATEST" ] || refuse "I could not read the list of releases at $FEED_URL. Give the version number instead."
    TARGET="$LATEST"
  fi
fi
[ -n "$TARGET" ] || refuse "Say which version: $0 1.6.0   (or 'latest'). Run with --help for more."
printf '%s' "$TARGET" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || refuse "'$TARGET' is not a version number like 1.6.0."

step "Plan"
say "Service:      $SERVICE   ($COMPOSE_FILE)"
say "Now:          $CURRENT"
say "Update to:    $TARGET"
say "Written as:   $VAR=<$( [ "$PIN" = digest ] && echo 'image fingerprint' || echo "$TARGET" )> in $ENV_FILE"
say "Health check: $HEALTH (waits up to ${WAIT}s)"
say "Backup to:    $BACKUP_DIR"
say "Then:         pull, check PegBit's signature, back up, restart, check health, go back if it fails."

if [ "$DRY" = 1 ]; then
  say ""
  say "Dry run: nothing was changed."
  exit 0
fi

if [ "$ASSUME_YES" != 1 ]; then
  printf '\nGo ahead? Type yes: '
  read -r answer || answer=""
  [ "$answer" = "yes" ] || refuse "You did not type yes."
fi

# ── 1. Pull the new version and find its fingerprint ────────────────────────
step "Downloading $IMAGE:$TARGET"
if ! docker pull "$IMAGE:$TARGET" >/dev/null 2>&1; then
  refuse "I could not download $IMAGE:$TARGET. Either that version is not published yet (images start at 1.6.0), or this server cannot reach ghcr.io."
fi
REF="$(docker inspect --format '{{index .RepoDigests 0}}' "$IMAGE:$TARGET" 2>/dev/null || true)"
DIGEST="${REF#*@}"
printf '%s' "$DIGEST" | grep -Eq '^sha256:[0-9a-f]{64}$' || refuse "I could not read the fingerprint of the image I downloaded."
say "Fingerprint: $DIGEST"

# ── 2. Check the signature ──────────────────────────────────────────────────
if [ "$SKIP_VERIFY" = 1 ]; then
  say ""
  say "WARNING: --skip-verify was used. The signature was NOT checked."
else
  step "Checking PegBit's signature"
  if [ "${WITNESS_COSIGN_MODE:-auto}" != docker ] && command -v cosign >/dev/null 2>&1; then
    verify_cmd=(cosign verify "$IMAGE@$DIGEST" --certificate-identity-regexp "$IDENTITY_REGEX" --certificate-oidc-issuer "$OIDC_ISSUER")
  else
    DOCKER_CFG="${DOCKER_CONFIG:-$HOME/.docker}/config.json"
    verify_cmd=(docker run --rm --user 0 -v "$DOCKER_CFG:/root/.docker/config.json:ro" "$COSIGN_IMAGE" verify "$IMAGE@$DIGEST" --certificate-identity-regexp "$IDENTITY_REGEX" --certificate-oidc-issuer "$OIDC_ISSUER")
  fi
  if ! "${verify_cmd[@]}" >/dev/null 2>&1; then
    log_result "REFUSED: signature check failed"
    refuse "The signature check FAILED for $IMAGE@$DIGEST. Do not run this image. Tell PegBit."
  fi
  say "Signature is good: built and signed by PegBit's release process."
fi

# ── 3. Back up the evidence ─────────────────────────────────────────────────
step "Backing up the evidence"
if [ -z "$VOLUME" ]; then
  CID="$(compose ps -q "$SERVICE" 2>/dev/null | head -n 1 || true)"
  if [ -n "$CID" ]; then
    VOLUME="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data/witness"}}{{.Name}}{{end}}{{end}}' "$CID" 2>/dev/null || true)"
  fi
fi
[ -n "$VOLUME" ] || refuse "I could not find the evidence volume (the service may be stopped). Name it with --volume. The new image was only downloaded."
mkdir -p "$BACKUP_DIR"
BACKUP_ABS="$(cd "$BACKUP_DIR" && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="$BACKUP_ABS/witness-$SERVICE-$STAMP.tar.gz"
# Uses the image just verified, so nothing else is downloaded.
if ! docker run --rm --user 0 --entrypoint tar -v "$VOLUME:/data:ro" -v "$BACKUP_ABS:/backup" "$IMAGE@$DIGEST" czf "/backup/witness-$SERVICE-$STAMP.tar.gz" -C /data . >/dev/null 2>&1; then
  refuse "The backup failed, so I stopped before changing anything."
fi
[ -s "$BACKUP_FILE" ] || refuse "The backup file is empty, so I stopped before changing anything."
say "Backup: $BACKUP_FILE"

# ── 4. Change the version and restart ───────────────────────────────────────
step "Updating"
ENV_COPY="$ENV_FILE.before-update-$STAMP"
cp -p "$ENV_FILE" "$ENV_COPY"
chmod 600 "$ENV_COPY" 2>/dev/null || true
if [ "$PIN" = digest ]; then NEW_VALUE="$DIGEST"; else NEW_VALUE="$TARGET"; fi
set_env_value "$NEW_VALUE"
say "$VAR is now $NEW_VALUE (the old $ENV_FILE is kept as $ENV_COPY)"

go_back() { # $1 = why
  say ""
  say "Going back to the old version because: $1"
  set_env_value "$CURRENT_RAW"
  if compose up -d "$SERVICE" >/dev/null 2>&1 && wait_healthy; then
    say "Back on the old version, and healthy. Your evidence is safe (backup: $BACKUP_FILE)."
    log_result "FAILED and rolled back: $1"
  else
    say "I put the old version back but it is not healthy yet. Look at:  docker compose -f $COMPOSE_FILE logs $SERVICE"
    say "Your backup is at $BACKUP_FILE and the old settings are in $ENV_COPY."
    log_result "FAILED, rollback needs attention: $1"
  fi
  exit 1
}

if ! compose up -d "$SERVICE" >/dev/null 2>&1; then go_back "docker compose could not start the new version"; fi

# ── 5. Check health ─────────────────────────────────────────────────────────
step "Checking it is healthy"
if ! wait_healthy; then go_back "the health check at $HEALTH did not say ok within ${WAIT} seconds"; fi
say "Healthy."

log_result "updated"
step "Done"
say "Updated $SERVICE from $CURRENT to $TARGET."
say "Fingerprint: $DIGEST"
say "Backup:      $BACKUP_FILE"
say "Logged in:   $LOG_FILE"
say ""
say "Next: sign in to the console, look at the Overview page, and send one real request."
if [ "$PIN" = version ]; then
  say "To go back later:  $0 --yes $CURRENT_RAW"
else
  say "To go back later: put the old $VAR value back in $ENV_FILE (it is kept in $ENV_COPY) and run: docker compose -f $COMPOSE_FILE up -d $SERVICE"
fi
