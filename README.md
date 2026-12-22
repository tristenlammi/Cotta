# Cotta

Self-hosted SSH in the browser, without the clutter.

- **One click to connect.** Paste `ssh user@host -p 2222`, a `user@host`, or a bare IP and Cotta fills in the rest.
- **Sessions stay running on the server.** Close the tab, open Cotta on your phone, and pick up where you left off.
- **Files on the same connection.** Browse the server, drag files in from your device, download, rename and delete, without logging in a second time.
- **Saved commands.** Keep commands per server (or for all of them) as buttons under the terminal. Saved commands and anything you paste are shown for review first, and only sent when you press Send.
- **Light and dark.** Follows your system setting, with a switch to override it.
- **No account, no cloud.** One small container; keys and passwords are encrypted with your master passphrase.

Early days: expect rough edges.

## Install

On a machine with git and Docker:

```bash
curl -fsSL https://raw.githubusercontent.com/tristenlammi/Cotta/main/install.sh | sh
```

The script prints the address to open: the machine's network address and a port, for example `http://192.168.1.20:8230`. It uses port 8230, or the next free one above it. Choose a master passphrase when it opens; there is no way to recover it.

Cotta installs into `~/cotta` (on Unraid, `/mnt/user/appdata/cotta`) as a container named `Cotta`, reachable from your local network. Settings are in the `.env` file there:

- set `COTTA_BIND=127.0.0.1` to answer on that machine only, or
- set `TUNNEL_TOKEN` (and the `COTTA_CF_*` values) to add a Cloudflare Tunnel for access from outside.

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

## Backup and restore

You can download a consistent backup of your database from **Vault & backup** in the web interface while Cotta is running. Passwords, private keys and saved commands stay encrypted inside the file, while server names, user names and addresses are readable — keep backups private. A backup opens with the master passphrase that was in use when it was made; changing your passphrase later does not change old backups.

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

`go run ./cmd/devsshd` starts a fake SSH server on `127.0.0.1:2222` for trying the UI without a real machine.

## Licence

MIT — see [LICENSE](LICENSE).
