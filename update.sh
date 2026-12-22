#!/bin/sh
# Update Cotta to the latest version and (re)start it.
#
#   cd ~/cotta && ./update.sh
#
# Restarting ends any running SSH sessions. Your servers, keys and saved
# commands are kept. Also run this after editing .env.
set -eu

cd "$(dirname "$0")"

say() { printf '\n==> %s\n' "$1"; }
die() { printf '\nError: %s\n' "$1" >&2; exit 1; }

[ -d .git ] || die "This folder isn't a Cotta checkout. Run install.sh instead."
docker info >/dev/null 2>&1 || die "Can't talk to Docker. Is it running?"

if [ "${1:-}" != "--skip-pull" ]; then
	say "Fetching the latest version"
	before="$(git rev-parse HEAD)"
	git pull --ff-only || die "Couldn't update cleanly. If you edited files here, undo those changes and try again."
	if [ "$before" != "$(git rev-parse HEAD)" ]; then
		# This script may itself have changed; continue with the new copy.
		exec sh ./update.sh --skip-pull
	fi
	echo "Already up to date."
fi

# --- settings in .env ---
[ -f .env ] || { cp .env.example .env; chmod 600 .env; }

# Read a value from .env without executing the file, the way Docker compose
# does: without surrounding quotes or spaces, a comment after it, or a
# Windows line ending.
setting() {
	value="$(sed -n "s/^$1=//p" .env | tail -n 1 | tr -d '\r' | sed 's/^[[:space:]]*//')"
	case "$value" in
		\"*\"*) value="${value#\"}" && value="${value%%\"*}" ;;
		\'*\'*) value="${value#\'}" && value="${value%%\'*}" ;;
		*) value="$(printf '%s\n' "$value" | sed -e 's/ #.*$//' -e 's/[[:space:]]*$//')" ;;
	esac
	printf '%s\n' "$value"
}

# Set KEY to VALUE in .env, replacing an existing line or adding one.
set_setting() {
	if grep -q "^$1=" .env; then
		sed "s/^$1=.*/$1=$2/" .env > .env.tmp
		cat .env.tmp > .env
		rm -f .env.tmp
	else
		# Don't join onto a last line that has no line break.
		[ -z "$(tail -c 1 .env)" ] || echo >> .env
		printf '%s=%s\n' "$1" "$2" >> .env
	fi
}

# An earlier version could write a line here that compose can't read, which
# made every docker compose command fail. Empty it before the first one; it is
# filled in again below.
if sed -n 's/^COTTA_HTTPS_DETECTED=//p' .env | tr -d '\r' | grep -q '[^A-Za-z0-9.:,-]'; then
	set_setting COTTA_HTTPS_DETECTED ""
fi

# --- data folder ---
# Cotta's database lives in ./data, next to this script. The container does
# not run as root, so the folder must belong to the user it runs as.
mkdir -p data
if [ "$(id -u)" = 0 ]; then
	OWNER="65532:65532" # the image's built-in unprivileged user
	chown -R "$OWNER" data
else
	OWNER="$(id -u):$(id -g)" # run the container as you, so you own the files
	set_setting COTTA_UID "$(id -u)"
	set_setting COTTA_GID "$(id -g)"
fi
chmod 700 data

# One-time move for installs that kept data in a Docker volume.
if [ ! -f data/cotta.db ]; then
	OLD_VOLUME="$(docker volume ls -q --filter label=com.docker.compose.volume=cotta-data 2>/dev/null | head -n 1)"
	if [ -n "$OLD_VOLUME" ]; then
		say "Moving your data out of the Docker volume into $(pwd)/data"
		docker compose down >/dev/null 2>&1 || true # stop Cotta so the database is at rest
		docker run --rm -v "$OLD_VOLUME":/from:ro -v "$(pwd)/data":/to alpine \
			sh -c "cp -a /from/. /to/ && chown -R $OWNER /to" ||
			die "Couldn't copy the data. Nothing was deleted; the volume '$OLD_VOLUME' is untouched."
		echo "Done. The old volume '$OLD_VOLUME' was left in place as a backup."
		echo "Once you've checked Cotta works, remove it with: docker volume rm $OLD_VOLUME"
	fi
fi

# --- port picking ---
# True if something on this machine is already listening on TCP port $1.
port_in_use() {
	if command -v ss >/dev/null 2>&1; then
		ss -Hltn 2>/dev/null | awk '{print $4}' | grep -q "[:.]$1\$"
	elif command -v netstat >/dev/null 2>&1; then
		netstat -an 2>/dev/null | grep -i listen | awk '{print $4}' | grep -q "[:.]$1\$"
	elif command -v nc >/dev/null 2>&1; then
		nc -z 127.0.0.1 "$1" >/dev/null 2>&1
	else
		return 1 # no way to check; assume it is free
	fi
}

FIRST_PORT=8230

# Print the first unused port, counting up from FIRST_PORT.
free_port() {
	port="$FIRST_PORT"
	while [ "$port" -lt $((FIRST_PORT + 100)) ] && port_in_use "$port"; do
		port=$((port + 1))
	done
	echo "$port"
}

# One-time change for early installs, recognised by a comment line their
# .env was created with: those answered on this machine only and counted
# ports up from 8080. Move them to the current defaults.
OLD_NOTE='# Where Cotta listens on the Docker host. 127.0.0.1 = this machine only.'
if grep -qxF "$OLD_NOTE" .env; then
	if [ "$(setting COTTA_BIND)" = "127.0.0.1" ] && [ -z "$(setting TUNNEL_TOKEN)" ]; then
		set_setting COTTA_BIND 0.0.0.0
		echo "Cotta will now answer on this machine's network address, not just localhost."
	fi
	set_setting COTTA_PORT "" # re-picked below, from $FIRST_PORT
	grep -vxF "$OLD_NOTE" .env > .env.tmp || true
	cat .env.tmp > .env
	rm -f .env.tmp
fi

PORT="$(setting COTTA_PORT)"
if [ -z "$PORT" ]; then
	PORT="$(free_port)"
	set_setting COTTA_PORT "$PORT"
	echo "Cotta will use port $PORT (saved in .env)."
elif [ -z "$(docker compose ps --status running -q cotta 2>/dev/null)" ] && port_in_use "$PORT"; then
	# Cotta isn't running, so something else holds its port: move.
	TAKEN="$PORT"
	PORT="$(free_port)"
	set_setting COTTA_PORT "$PORT"
	echo "Port $TAKEN is already in use on this machine, so Cotta will use $PORT (saved in .env)."
fi

# --- names for the HTTPS certificate ---
# The container can't see this machine's name or network address, so they are
# passed in through .env. Only COTTA_HTTPS_DETECTED is written here; names
# added by hand live in COTTA_HTTPS_NAMES.
BIND="$(setting COTTA_BIND)"
BIND="${BIND:-0.0.0.0}"

# This machine's address on the local network, if we can tell.
lan_ip() {
	found="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)"
	[ -n "$found" ] || found="$(hostname -I 2>/dev/null | awk '{print $1}')"
	[ -n "$found" ] || found="$(ifconfig 2>/dev/null | sed -n 's/.*inet \(addr:\)\{0,1\}\([0-9.]*\).*/\2/p' | grep -v '^127\.' | head -n 1)"
	echo "$found"
}

case "$BIND" in
	0.0.0.0 | 127.0.0.1 | *:* | *[!0-9a-fA-F.:]*) HOST_IP="$(lan_ip)" ;;
	*) HOST_IP="$BIND" ;; # answers on this one address only
esac

# Without an address (network down?) keep what was found last time.
if [ -n "$HOST_IP" ] || [ -z "$(setting COTTA_HTTPS_DETECTED)" ]; then
	DETECTED="$HOST_IP"
	FULL_NAME="$(uname -n | tr 'A-Z' 'a-z')"
	SHORT_NAME="${FULL_NAME%%.*}"
	case "$FULL_NAME" in
		'' | localhost* | *[!a-z0-9.-]*) ;; # nothing a certificate can hold
		"$SHORT_NAME") DETECTED="$DETECTED,$SHORT_NAME,$SHORT_NAME.local" ;;
		*) DETECTED="$DETECTED,$SHORT_NAME,$SHORT_NAME.local,$FULL_NAME" ;;
	esac
	DETECTED="${DETECTED#,}"
	[ "$DETECTED" = "$(setting COTTA_HTTPS_DETECTED)" ] || set_setting COTTA_HTTPS_DETECTED "$DETECTED"
fi

# --- start ---
# Always recreate: Docker doesn't notice changes inside the data folder, such
# as another certificate, and would leave the old Cotta running.
say "Building and starting Cotta"
if [ -n "$(setting TUNNEL_TOKEN)" ]; then
	docker compose --profile tunnel up -d --build --force-recreate
else
	docker compose up -d --build --force-recreate
fi

# Wait until it answers, so that a problem shows up here and not only in the
# browser.
tries=0
until docker compose exec -T cotta /cotta healthcheck </dev/null >/dev/null 2>&1; do
	tries=$((tries + 1))
	if [ "$tries" -ge 30 ]; then
		say "Cotta's last messages"
		docker compose logs --tail 20 cotta </dev/null || true
		die "Cotta was started but doesn't answer. The messages above say why. Your data and .env were kept."
	fi
	sleep 1
done

case "$(setting COTTA_HTTPS | tr 'A-Z' 'a-z')" in
	off | false | no | 0) SCHEME=http ;;
	*) SCHEME=https ;;
esac
# Empty when HTTPS is off or uses your own certificate.
FINGERPRINT="$(docker compose exec -T cotta /cotta fingerprint </dev/null 2>/dev/null || true)"
# Empty once the vault has been set up.
SETUP_CODE="$(docker compose exec -T cotta /cotta setup-code </dev/null 2>/dev/null | tr -d '\r' || true)"

show_setup_code() {
	[ -n "$SETUP_CODE" ] || return 0
	echo
	echo "One-time setup code (needed to choose your master passphrase):"
	echo
	echo "    $SETUP_CODE"
	echo
	echo "To see it again: docker logs Cotta"
	echo "(or: docker compose exec -T cotta /cotta setup-code)"
}

if [ -n "$SETUP_CODE" ]; then
	PASS_ACTION="choose your master passphrase"
else
	PASS_ACTION="enter your master passphrase"
fi

say "Cotta is running."
if [ "$BIND" = "127.0.0.1" ]; then
	ADDRESS="$SCHEME://localhost:$PORT"
	echo "Open $ADDRESS on this machine and $PASS_ACTION."
	[ "$SCHEME" = http ] || echo "http://localhost:$PORT works too: it never leaves this machine."
	show_setup_code
	echo
	echo "It only answers on this machine. To reach it from your network, set"
	echo "COTTA_BIND=0.0.0.0 in .env here and run ./update.sh again."
else
	if [ -n "$HOST_IP" ]; then
		ADDRESS="$SCHEME://$HOST_IP:$PORT"
	else
		ADDRESS="$SCHEME://<this machine's address>:$PORT"
	fi
	echo "Open $ADDRESS and $PASS_ACTION."
	show_setup_code
	echo
	echo "Anyone on your network can reach that sign-in page. Don't forward this"
	echo "port from the internet; use a Cloudflare Tunnel for access from outside."
fi
if [ -n "$FINGERPRINT" ]; then
	echo
	echo "Your browser warns about that address until your device trusts Cotta's"
	echo "certificate; the connection is encrypted either way. To stop the warning,"
	echo "download $ADDRESS/cotta-ca.crt and trust it (README.md says how)."
	echo "First compare its SHA-256 fingerprint with this one:"
	echo "$FINGERPRINT"
elif [ "$SCHEME" = https ] && [ -n "$(setting COTTA_TLS_CERT)" ]; then
	echo
	echo "Cotta uses your own certificate. Open it by a name that certificate is for."
fi
echo
echo "Your data lives in $(pwd)/data — back that folder up. To stop: docker compose down"
