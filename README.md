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

The script prints the address to open: the machine's network address and a port, for example `https://192.168.1.20:8230`. It uses port 8230, or the next free one above it. Your browser will warn about the certificate the first time; see [HTTPS](#https). Choose a master passphrase when it opens; there is no way to recover it.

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

Then open `https://localhost:8230`, or `http://localhost:8230` to skip the certificate warning.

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
