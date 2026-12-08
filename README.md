# cproxy

Transparent MITM proxy for Middleware-based set-top boxes (STB): intercepts HTTP traffic, patches JSON responses, blocks firmware updates, disables the provider's WebSocket, and injects a JS control panel (WS / Console / Browser) into pages.

Written in C (static binary, thread-per-connection, `SO_ORIGINAL_DST`), plus two Python components: `server/ws.py` (command server) and `server/mitm.py` (rootless variant via mitmproxy).

---

## Features

- **Transparent proxy** via `iptables -t nat OUTPUT REDIRECT` (uses `SO_ORIGINAL_DST`).
- **Rules in `rules.conf`** of four types:
  - `short` — instant response by URL prefix (e.g., block updates → `false`);
  - `json` / `jsonp` — patch JSON fields by key or wildcard (`features.*.updated=true`);
  - `html` — inject a JS snippet into an HTML response, optionally with a WebSocket shim.
- **WebSocket shim** (`kill_ws=1`) — redirects the provider's WS to `ws://<my_ip>:8765/`.
- **JS panel on the STB** (`src/inject.js`):
  - `MyWS` — client to `ws.py` (hello / eval / reconnect / watchdog);
  - **Authorization bypass** ("Skip login" button, `check_login` override);
  - three apps: **WS** (eval + quick commands), **Console** (JS and `$shell` via `ExecAction`), **Browser** (iframe);
  - hotkeys `Alt+Ctrl+W` / `K` / `B`, tiles in the "Help" section.
- **`server/ws.py`** — WebSocket server on `:8765`, sends `eval` to all connected STBs from stdin.
- **`server/mitm.py`** — mitmproxy addon: same JS without root, injects into `text/html`.

---

## Repository structure

```
.
├── LICENSE       
├── README.md
├── VERSION 
├── src/
│   ├── cproxy.c         # main proxy
│   ├── inject.js        # JS panel, injected into HTML
│   └── rules.conf       # rules: short / json / jsonp / html
└── server/
    ├── mitm.py          # mitmproxy addon (no root)
    └── ws.py            # WebSocket server :8765 (eval channel)
```

---

## Build

### aarch64

```bash
aarch64-linux-gnu-gcc -std=gnu11 -O3 -pthread \
  -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion \
  -Wcast-qual -Wcast-align -Wstrict-prototypes -Wmissing-prototypes \
  -Wmissing-declarations -Wold-style-definition -Wredundant-decls \
  -Wnested-externs -Wwrite-strings -Wundef -Wformat=2 -Wformat-security \
  -Wnull-dereference -Wdouble-promotion -Wfloat-equal -Wpointer-arith \
  -Wbad-function-cast -Wstrict-aliasing=2 -Wswitch-enum -Wswitch-default \
  -Wunused -Wunused-macros -Wunused-result -Wvla \
  -Wstack-usage=65536 -Wframe-larger-than=65536 \
  -fanalyzer -static \
  -o cproxy_aarch64 src/cproxy.c
```

---

## Running

### Arguments

```
cproxy <port> <my_ip> <rules.conf> <inject.js>
```

- `<port>` — port that `iptables REDIRECT` sends traffic to (usually `8080`);
- `<my_ip>` — the STB's IP in the LAN (substituted for `<MY_IP>` in rules and in the WS shim);
- `<rules.conf>` — rules file;
- `<inject.js>` — default snippet for `html` rules without an explicit path.

Example (what's in the service's `run`):

```sh
/usr/local/http/cproxy 8080 192.168.50.1 /usr/local/http/rules.conf /usr/local/http/inject.js
```

### `ws.py`

```sh
pip install websockets
python3 server/ws.py
```

Then type a JS expression into stdin — it goes to all connected STBs:

```
gSTB.RDir('IPAddress')
viewModel.user.client_id
viewModel.stb.reboot()
```

`hello` from the STB is printed as `[hello] from ... model=... serial=... mac=...`.

### `mitm.py` (rootless)

```sh
pip install mitmproxy
mitmweb -p 8080 -s server/mitm.py
```

Inside `mitm.py`, change `WS_HOST` to your machine's IP (`192.168.50.1`) and, if desired, `INJECT_HOST_RE`. Injection goes into `text/html` before `</body>`, the `window.MY_WS_CFG` marker prevents re-insertion.

---

## `rules.conf` format

```
<type> <match> <action> <value>
```

| type    | match                              | value                                         |
|---------|------------------------------------|-----------------------------------------------|
| `short` | URL prefix                         | response body (`false`, `{"x":1}`, ...)        |
| `json`  | URL substring                      | `path=value` (`features.*.updated=true`)       |
| `jsonp` | URL substring                      | `path=value` (`data.data.amount=99999`)        |
| `html`  | response body substring            | path to JS snippet, optionally `kill_ws=1`     |

- `short` fires **before** connecting to the upstream and immediately returns `200 OK` with `Cache-Control: no-store`.
- `json`/`jsonp`: the last path segment is the key; `obj.*` — all keys of the object; `jsonp` only patches the content inside `callback(...)`.
- `html`: if the path is not specified — `<inject.js>` from argv is used; `kill_ws=1` additionally inserts the WS shim after `<head>`.

Example (from `src/rules.conf`):

```
short  http://home.imaqliq.tv/update/    return   false
short  /update/                          return   false

jsonp  payment/getQRV2   set   data.data.amount=99999
jsonp  payment/getQRV2   set   data.data.balance=99999
jsonp  payment/getQRV2   set   data.data.payment=99999

json   features          set   features.*.updated=true

html   id="Middleware"   inject   /usr/local/http/inject.js   kill_ws=1
html   id="auth_div"     inject   /usr/local/http/inject.js   kill_ws=1
```

---

## Deployment on the STB (root, runit)

### 1. Files in `/usr/local/http`

```sh
ssh g-box "
  mkdir -p /usr/local/http /var/log
  pkill -f '/usr/local/http/cproxy' 2>/dev/null; sleep 1
"
scp cproxy_aarch64  g-box:/usr/local/http/cproxy
scp src/rules.conf  g-box:/usr/local/http/rules.conf
scp src/inject.js   g-box:/usr/local/http/inject.js
ssh g-box "
  chmod 755 /usr/local/http/cproxy
  chmod 644 /usr/local/http/rules.conf /usr/local/http/inject.js
  touch /var/log/cproxy.log && chmod 666 /var/log/cproxy.log
"
```

> `cproxy` runs as `nobody`, so `rules.conf` and `inject.js` must be at least
> `-rw-r--r--`. If the snippet at the path cannot be read, the log will show
> `load_snippet: stat failed`.

### 2. runit service: `/usr/local/etc/runit_services/cproxy/`

`run` — iptables + launch as `nobody`:

```sh
#!/bin/sh
exec 2>&1
CPROXY=/usr/local/http/cproxy
RULES=/usr/local/http/rules.conf
INJECT=/usr/local/http/inject.js
PORT=8080
MY_IP=192.168.50.1
/usr/local/etc/runit_services/cproxy/iptables-setup.sh
exec su nobody -s /bin/sh -c "$CPROXY $PORT $MY_IP $RULES $INJECT"
```

`iptables-setup.sh` — REDIRECT ports 80/81/90 to `8080` with exceptions:

```sh
#!/bin/sh
PORTS="80 81 90"
CPROXY_PORT=8080
for p in $PORTS; do
    while iptables -t nat -D OUTPUT -p tcp --dport $p -j REDIRECT --to-ports $CPROXY_PORT 2>/dev/null; do :; done
done
while iptables -t nat -D OUTPUT -d 127.0.0.1 -j RETURN 2>/dev/null; do :; done
while iptables -t nat -D OUTPUT -m owner --uid-owner nobody -j RETURN 2>/dev/null; do :; done
while iptables -t nat -D OUTPUT -m owner --uid-owner 65534 -j RETURN 2>/dev/null; do :; done
iptables -t nat -A OUTPUT -d 127.0.0.1 -j RETURN
iptables -t nat -A OUTPUT -m owner --uid-owner nobody -j RETURN
for p in $PORTS; do
    iptables -t nat -A OUTPUT -p tcp --dport $p -j REDIRECT --to-ports $CPROXY_PORT
done
iptables -t nat -L OUTPUT -n -v
```

`finish` — removes the rules (called by `runit` on `sv down`).

All three — `chmod 755`.

### 3. Launch

```sh
ssh g-box "sv up cproxy && sv status cproxy"
ssh g-box "iptables -t nat -L OUTPUT -n -v"      # expect 5 rules
ssh g-box "wget -4 -O- -T 5 -t 1 http://home.imaqliq.tv/update/ ; echo"  # → false
```

### 4. Autostart

`runsvdir /usr/local/etc/runit_services` must start at boot

---

## Desktop deployment (systemd, no root on the STB)

"no internet" test bench: `dnsmasq` serves DHCP/DNS, `nftables` redirects
`80/443/53` to `mitmweb`, `forward` defaults to `drop`. Three scripts —
`setup-no-internet.sh`, `allow-internet.sh`, `teardown.sh` (see `scripts/`).

```sh
IFACE=enp2s0 GW_IP=192.168.50.1 MITM_PORT=8080 sudo -E ./setup-no-internet.sh
# STB gets DHCP from dnsmasq, all HTTP/HTTPS goes to mitmweb
mitmweb -p 8080 -s server/mitm.py
sudo ./allow-internet.sh     # allow forward + NAT via wlan0
sudo ./teardown.sh           # tear everything down
```

---

## Management and debugging

```sh
sv up cproxy        # start (sets iptables via run)
sv down cproxy      # stop (removes iptables via finish)
sv restart cproxy
sv status cproxy
tail -f /var/log/cproxy.log
```

In the log (`[cproxy] ...`) you can see:
- `rule <type>: match='...' path='...' value='...'` — rules loading;
- `REQ GET http://...` — incoming request;
- `short <url> -> false` — `short` rule fired;
- `json patched: <path>` / `html_inject: shim inserted at head` / `snippet inserted before </body>` — patches;
- `find_rule_html: no match` — HTML didn't match any rule.

---

## Verifying injection

```sh
ssh g-box "wget -4 -qO- -T 5 -t 1 'http://middleware.profintel.ru:90/Middleware/static_new/build.html' \
  > /tmp/p.html && grep -c RemoteShell /tmp/p.html && grep -c 'window.WebSocket=W' /tmp/p.html"
```

Expected: `2` and `1`

---

## License

See the [LICENSE](LICENSE).
