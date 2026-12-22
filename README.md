# Porxy-Transfer-based-Shield

Dynamic kernel-level IP firewall (`nftables` / `ipset`) + real-time **UID + IP** whitelist bridge for **Velocity** `mainproxy` → `backendproxy` (Practice) transfers.

- **JPremium stays 100% untouched** (links players only after entering an auth-passed server like `lobby`).
- **Velocity `modern` forwarding stays 100% untouched** on both proxies.
- **Blocks proxied/botnet DDoS** via kernel default-`DROP` on backend running port(s) (TCP & optional UDP).
- **Blocks same-IP / router floods** via kernel per-IP rate limiting + max concurrent connections + temp ban.
- **Blocks cracked OP spoofing** even from the same Wi-Fi/CGNAT IP via local `(ip, username/uuid)` verification on `backendproxy`.
- **Real-time Web Panel** with Groups, green/red live proxy status, whitelisted player count, and a live Group Console at the bottom of every group.

---

## Folder Structure

```text
├── panel/                  # Web Panel + Kernel Firewall Agent (run on backendproxy VM)
│   ├── .env.example        # PANEL_PORT (Web UI) + PLUGIN_PORT (plugin API)
│   ├── server.js           # Dual HTTP/WS servers
│   ├── lib/
│   │   ├── config.js
│   │   ├── auth.js
│   │   ├── store.js
│   │   └── firewall.js     # nftables / ipset / mock driver
│   └── public/             # Dark-theme dashboard UI & live console
└── plugin/                 # Single Velocity plugin JAR (mainproxy + backendproxy)
    ├── pom.xml
    └── src/main/...
```

---

## 1. Install Web Panel (on your backendproxy VM — Ubuntu/Debian)

```bash
git clone https://github.com/pixelwrold3/Porxy-Transfer-based-Shield.git
cd Porxy-Transfer-based-Shield/panel
npm install
cp .env.example .env
nano .env
```

Edit `.env`:
```env
PANEL_PORT=3000          # Web UI port (browser)
PLUGIN_PORT=4000         # Dedicated additional port for plugins
ADMIN_USER=admin
ADMIN_PASS=YourStrongPasswordHere
JWT_SECRET=LongRandomSecretStringHere
FIREWALL_DRIVER=auto     # auto | nftables | ipset | mock
RATE_LIMIT_PER_IP=5/second
RATE_LIMIT_BURST=15
MAX_CONN_PER_IP=4
BAN_SECONDS=60
```

Run as root (required for `nftables` / `ipset` kernel rules):
```bash
sudo npm start
```
*(Recommended: run with `pm2` or `systemd` so it stays online after logout.)*

> **Security Tip:** Lock `PLUGIN_PORT` (e.g. `4000`) to only `127.0.0.1` and your `mainproxy` IP, and lock your backend game server ports (e.g. `19175`, `19176`, `19178`) to `127.0.0.1`.

---

## 2. Build the Velocity Plugin JAR

Requires Java 17+ and Maven:
```bash
cd plugin
mvn clean package
```
Output JAR: `plugin/target/proxy-transfer-shield-1.0.0.jar`

Drop the **same JAR** into `plugins/` on both your **`mainproxy`** and **`backendproxy`**, then start once to auto-generate:
- `plugins/proxy-shield/server-setting.yml`
- `plugins/proxy-shield/web-connector.yml`

---

## 3. Link Proxies in the Web Panel

1. Open `http://<backend-vm-ip>:3000` and log in.
2. Click **+** to **Create a Group** (e.g. `Practice Network`).
3. Click **+ Add Proxy**:
   - **`mainproxy`**: enter machine IP + allocated plugin port (e.g. `25600`). Copy the generated `web-connector.yml`.
   - **`backendproxy`**: bind IP `0.0.0.0` (plus optional Public IP so remote `mainproxy` can reach it), allocated plugin port (e.g. `25601`), and **game running TCP / UDP port(s)**. Copy the generated `web-connector.yml`.
4. Set `proxy-type` (`mainproxy` or `backendproxy`) and `plugin-port` in each proxy's `plugins/proxy-shield/server-setting.yml`.
5. Paste each proxy's `web-connector.yml` and restart both proxies.
6. Console prints **`PLUGIN HAS BEEN LINKED FROM WEB PANEL!`** and the panel status turns **GREEN**.

---

## How the Real-Time Sync Works

1. Player finishes JPremium login on `mainproxy` and enters `lobby` (`auth-passed-servers`).
2. `mainproxy` plugin pushes `{ uuid, username, ip }` directly to `backendproxy` plugin over its allocated `plugin-port`.
3. `backendproxy` plugin whitelists `{ uuid, username, ip }` locally and tells the local Web Panel (`PLUGIN_PORT`) to kernel-whitelist `ip` on the configured running port(s).
4. Player runs `/transfer` (or `/transfer <backend-name>`) → transfers to `backendproxy` (with configurable `grace-seconds`, default `5s`, keeping the IP & UID whitelisted during the disconnect/reconnect gap).
5. Both plugins continuously verify player presence with each other. Only when the player is absent from **both** proxies (and no other player shares that IP) are both the UID and kernel IP removed.
