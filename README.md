# Cotta

Self-hosted SSH in the browser, without the clutter.

- **One click to connect.** Paste `ssh user@host -p 2222`, a `user@host`, or a bare IP and Cotta fills in the rest.
- **Sessions stay running on the server.** Close the tab, open Cotta on your phone, and pick up where you left off.
- **Files on the same connection.** Browse the server, drag files in from your device, download, rename and delete, without logging in a second time.
- **One-time codes.** When a server asks for more than a password or key, such as a code from an authenticator app or a Duo approval, Cotta shows you its question. Your answer goes to the server and is never saved.
- **Jump hosts.** Reach a server through another one you've saved, or through up to three in a row. Set "Connect through" when you add or edit a server. Cotta signs in to each with its own login and checks the identity of each.
- **Import from SSH config.** Paste your OpenSSH `config` file (in the `.ssh` folder of your home folder) or choose it, tick the servers you want, and add them together, jump hosts included. Press "Import from SSH config" on the home page. Private key files aren't imported: add those under Keys. `Match` blocks and `Include` aren't followed; import an included file on its own.
- **Search and groups.** Find a server by typing part of its name, address, user or group, and sort servers into groups you can fold.
- **Saved commands.** Keep commands per server (or for all of them) as buttons under the terminal. Saved commands and anything you paste are shown for review first, and only sent when you press Send.
- **Light and dark.** Follows your system setting, with a switch to override it.
- **No account, no cloud.** One small container; keys and passwords are encrypted with your master passphrase.

Early days: expect rough edges.

## Install

On a machine with git and Docker:

```bash
curl -fsSL https://raw.githubusercontent.com/tristenlammi/Cotta/main/install.sh | sh
```

The script prints the address to open (for example `https://192.168.1.20:8230`) and a one-time setup code. It uses port 8230, or the next free one above it. Your browser will warn about the certificate the first time; see [HTTPS](#https). Enter the setup code to choose a master passphrase; there is no way to recover the passphrase. To see the code again before setup is done, run `docker logs Cotta` (or `docker compose exec -T cotta /cotta setup-code`).

Cotta installs into `~/cotta` (on Unraid, `/mnt/user/appdata/cotta`) as a container named `Cotta`, reachable from your local network. Settings are in the `.env` file there:

- set `COTTA_BIND=127.0.0.1` to answer on that machine only, or
- set `TUNNEL_TOKEN` (and the `COTTA_CF_*` values) to add a Cloudflare Tunnel for access from outside.

## HTTPS

Cotta answers `https://` on its port, so your passphrase can't be read on your network. If you type `http://`, it sends you to `https://`.

No public authority can vouch for an address like `192.168.1.20`, so Cotta makes its own certificate, and your browser warns until your device trusts it. You can click past the warning; the connection is encrypted either way. On an iPhone or iPad, and in Safari on a Mac, the terminal may not connect until the certificate is trusted.

### Trust the certificate

Do this once per device. It stays valid when you update Cotta.

1. Open `https://<address>:8230/cotta-ca.crt` and save the file.
2. Compare its SHA-256 fingerprint with the one `./update.sh` prints at the end (also in `docker logs Cotta`). If they differ, don't trust it.
3. Add it to the device:
   - **Windows:** open the file, choose Install Certificate, then the store "Trusted Root Certification Authorities". To see the fingerprint first, run `certutil -dump cotta-ca.crt` and look for "Cert Hash(sha256)".
   - **Mac:** open it in Keychain Access, then set it to "Always Trust". It shows the fingerprint there too.
   - **iPhone, iPad:** open it in Safari and install the profile in Settings, then turn it on under General > About > Certificate Trust Settings.
   - **Android:** Settings, search for "CA certificate", and install the file.
   - **Firefox:** if it still warns, import the file under Settings > Certificates > Authorities.

The certificate authority behind it can only vouch for private addresses, local names (such as `.local`, `.lan` and `.home`) and the names your machine had when it was made, not for other websites. Browsers that check these limits refuse its certificates for anything else, but not every browser may check them. Its key is in `data/tls`, so keep that folder and your backups private.

### Names and addresses

`./update.sh` puts the machine's name and address in the certificate. Run it again if they change. Add others in `.env`, for example `COTTA_HTTPS_NAMES=nas.local,192.168.1.50`. Devices that already trust Cotta accept the new certificate without doing anything.

The exception is a name outside what the authority may vouch for, such as `cotta.example.com` or a new machine name without an ending. Cotta leaves it out and says so in its log. To include it, delete the `data/tls` folder and run `./update.sh`; every device then has to trust the new certificate.

### Your own certificate

Put the certificate (with any intermediates) and its key, both PEM, in `data/certs`. Copy the files; links to other folders don't work inside the container. In `.env`, use the paths as the container sees them:

```
COTTA_TLS_CERT=/data/certs/cotta.crt
COTTA_TLS_KEY=/data/certs/cotta.key
```

Then run `./update.sh`, which also makes the files readable for Cotta when run as root; otherwise they must be readable by your user. Replaced files are picked up within a minute or so.

### Tunnels and reverse proxies

- A Cloudflare Tunnel keeps using `http://cotta:8080`, which is only reachable inside Docker.
- A reverse proxy that serves HTTPS can keep pointing at `http://<address>:8230` if it sends `X-Forwarded-Proto: https`. Caddy, Traefik and Nginx Proxy Manager do; in plain nginx add `proxy_set_header X-Forwarded-Proto $scheme;`.
- `http://localhost:8230` on the machine itself keeps working without a warning.

To go back to plain HTTP, set `COTTA_HTTPS=off` in `.env` and run `./update.sh`.

## Update

```bash
cd ~/cotta && ./update.sh
```

This pulls the latest version and restarts Cotta. Run it after editing `.env` too. Restarting ends running sessions; your servers, keys and saved commands are kept.

Your data (the encrypted vault and settings) lives in the `data` folder inside the install folder. Back that folder up.

## Run from source

```bash
go run ./cmd/cotta
```

Then open `https://localhost:8230`, or `http://localhost:8230` to skip the certificate warning. On a new install, enter the one-time setup code printed in the terminal to choose a master passphrase (run `go run ./cmd/cotta setup-code` to print it again before setup is done).

## Backup and restore

You can download a consistent backup of your database from **Vault & backup** in the web interface while Cotta is running. Passwords, private keys and saved commands stay encrypted inside the file, while server names, user names and addresses are readable — keep backups private. A backup opens with the master passphrase that was in use when it was made; changing your passphrase later does not change old backups.

The downloaded file holds the database (`cotta.db`) only — it does not include the HTTPS certificate files in `data/tls` or `data/certs`. On a new machine without `data/tls`, Cotta creates a new certificate authority and each device has to trust it again. To avoid that, copy the `data/tls` folder as well and keep it private, because it holds the authority's key.

### Restore with Docker

In your install folder (`~/cotta`, or `/mnt/user/appdata/cotta` on Unraid):

1. Stop Cotta:

   ```bash
   cd ~/cotta
   docker compose down
   ```

   If you run with a Cloudflare Tunnel, use `docker compose --profile tunnel down`.

2. Keep the current database under another name:

   ```bash
   mv data/cotta.db data/cotta.db.old
   ```

3. Copy the backup into the data folder as `cotta.db` with private permissions and the right ownership:

   ```bash
   cp /path/to/cotta-backup-YYYY-MM-DD.db data/cotta.db
   chmod 600 data/cotta.db
   ```

   The container does not run as root (`docker-compose.yml` uses `COTTA_UID` and `COTTA_GID` from `.env`, defaulting to `65532:65532`):

   - If you installed as `root` (for example on Unraid, where `COTTA_UID` is not set in `.env`):

     ```bash
     chown 65532:65532 data/cotta.db
     ```

   - If you installed as your own user (`COTTA_UID` and `COTTA_GID` are set in `.env` by `update.sh`):

     ```bash
     chown "$(id -u):$(id -g)" data/cotta.db
     ```

   If you also copied `data/tls` or `data/certs` onto a new machine, give them the same ownership (or run `./update.sh --skip-pull`, which sets ownership on `data` and updates `COTTA_HTTPS_DETECTED`).

4. Start Cotta again:

   ```bash
   docker compose up -d
   ```

   (Or `docker compose --profile tunnel up -d` if you use a Cloudflare Tunnel.)

5. Open Cotta in your browser and unlock it with the master passphrase that was in use when the backup was made. Once you have checked that everything is back, you can delete `data/cotta.db.old`.

### Restore when running from source

1. Stop Cotta (`Ctrl+C` or stop its service).
2. Keep the current database under another name (replace `data` if you pass a different `-data` / `COTTA_DATA` folder):

   ```bash
   mv data/cotta.db data/cotta.db.old
   ```

3. Put the backup in the data folder as `cotta.db` with private permissions, owned by the user that runs Cotta:

   ```bash
   cp /path/to/cotta-backup-YYYY-MM-DD.db data/cotta.db
   chmod 600 data/cotta.db
   ```

4. Start Cotta again (`go run ./cmd/cotta`).
5. Open Cotta in your browser and unlock it with the master passphrase that was in use when the backup was made. Once you have checked that everything is back, you can delete `data/cotta.db.old`.

## Good to know

- SSH connections start from the container, so servers must be reachable from its network.
- Sessions survive closing the browser, not restarting the container.
- Don't expose the port directly to the internet; put Cloudflare Access (or similar) in front.

## Develop

```bash
go test ./...
```

`go run ./cmd/devsshd` starts a fake SSH server on `127.0.0.1:2222` for trying the UI without a real machine. `go run ./cmd/devsshd 127.0.0.1:2222 code` makes it ask for a one-time code as well. It also works as a jump host: start a second one on another port and connect to that through the first.

Browser tests live in `e2e/`. They build Cotta from your checkout and run it in Chromium against throwaway data and the fake SSH server. They need Go and Node, and take a little over a minute because the idle lock is tested for real:

```bash
cd e2e
npm ci
npx playwright install chromium
npm test
```

## Licence

MIT — see [LICENSE](LICENSE).
