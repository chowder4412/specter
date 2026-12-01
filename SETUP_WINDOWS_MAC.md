# Running Specter on Windows or macOS

This guide gets you to 100% functionality on Windows or macOS using a bridged
Linux VM — the only setup that gives the attack engine full access to your LAN.

---

## Why a VM is required

Specter's attack engine uses Linux kernel features that do not exist on
Windows or macOS:

- **iptables** — redirects network traffic into the proxy
- **Raw ARP packet injection** — poisons network caches via scapy
- **IP forwarding** — routes victim traffic through your machine

A bridged Linux VM solves all three.  You browse the Specter GUI from your
normal Windows or macOS browser — the engine runs inside the VM where it has
full LAN access.

---

## What you need

| Item | Where to get it | Cost |
|---|---|---|
| VirtualBox | https://www.virtualbox.org/wiki/Downloads | Free |
| Kali Linux VM image | https://www.kali.org/get-kali/#kali-virtual-machines | Free |
| 4 GB RAM to spare | — | — |
| 20 GB disk space | — | — |

> **VirtualBox or VMware?**  VirtualBox is free and works well.
> VMware Workstation Player is also free and slightly more stable on Windows.
> Either works — the steps below use VirtualBox.

---

## Step 1 — Install VirtualBox

### Windows
1. Go to https://www.virtualbox.org/wiki/Downloads
2. Click **Windows hosts** and run the installer
3. Accept all defaults — click Next → Next → Install
4. Reboot if prompted

### macOS
1. Go to https://www.virtualbox.org/wiki/Downloads
2. Click **macOS / Intel hosts** (or **macOS / ARM hosts** for M1/M2/M3 chips)
3. Open the `.dmg` and run the installer
4. Go to **System Settings → Privacy & Security** and click **Allow** when
   macOS blocks the VirtualBox kernel extension
5. Reboot

---

## Step 2 — Download the Kali Linux VM

1. Go to https://www.kali.org/get-kali/#kali-virtual-machines
2. Click the **VirtualBox** tab
3. Download the `.7z` file (approximately 3 GB)
4. Extract it using:
   - Windows: [7-Zip](https://www.7-zip.org/) — right-click → Extract Here
   - macOS: The Archive Utility handles `.7z` or use
     `brew install p7zip && 7z x kali-*.7z`

You will get a folder containing a `.vbox` file and a `.vdi` disk image.

---

## Step 3 — Import the VM into VirtualBox

1. Open VirtualBox
2. Click **File → Import Appliance** (or double-click the `.vbox` file)
3. Select the `.vbox` file from the extracted folder
4. Click **Next → Import**
5. Wait for the import to finish (1–2 minutes)

---

## Step 4 — Set the network adapter to Bridged mode

> ⚠️ This is the critical step.  Without bridged mode the VM sits behind NAT
> and cannot see other devices on your LAN — ARP poisoning will not work.

1. Select the Kali VM in VirtualBox — do **not** start it yet
2. Click **Settings → Network**
3. Under **Adapter 1**:
   - Change **Attached to** from `NAT` to `Bridged Adapter`
   - Under **Name** select your physical network adapter
     (usually your Wi-Fi card, e.g. `Intel Wireless-AC 9560` or
     `en0` / `en1` on macOS)
4. Click **OK**

```
Before:  Adapter 1 → NAT
After:   Adapter 1 → Bridged Adapter → [your Wi-Fi or Ethernet card]
```

---

## Step 5 — Start Kali and log in

1. Click **Start** in VirtualBox
2. Default credentials for the pre-built Kali VM:
   ```
   Username: kali
   Password: kali
   ```
3. Open a terminal (right-click desktop → Open Terminal)
4. Check that Kali has a real LAN IP address (not 10.0.2.x which is NAT):
   ```bash
   ip addr show
   ```
   You should see an IP in your home network range, e.g. `192.168.1.x`

---

## Step 6 — Install Specter in the Kali VM

Open a terminal inside Kali and run these commands:

```bash
# Install Git and clone the repo
sudo apt update && sudo apt install -y git python3-pip nodejs npm
git clone https://github.com/your-org/specter.git
cd specter

# Install Python dependencies
pip3 install -r requirements.txt

# Install Node dependencies and build the React bundle
make install-js
make build

# Initialise the database
make db
```

---

## Step 7 — Set a password (recommended)

```bash
python3 -c "import bcrypt; print(bcrypt.hashpw(b'yourpassword', bcrypt.gensalt()).decode())"
```

Copy the output hash and export it:

```bash
export SPECTER_PASSWORD_HASH='$2b$12$...(your hash here)...'
```

To make it permanent, add that line to `~/.bashrc`:

```bash
echo "export SPECTER_PASSWORD_HASH='$2b$12$...'" >> ~/.bashrc
source ~/.bashrc
```

---

## Step 8 — Start Specter

You need **two terminals** open in Kali — one for the GUI server, one for the
attack engine.

### Terminal 1 — GUI server
```bash
cd specter
sudo python3 specter.py --global
```

The `--global` flag binds the server to `0.0.0.0` so you can reach it from
your Windows or macOS browser.

You will see:
```
Specter v1.0.0 — courtesy of r00t0v3rr1d3 & 0sm0s1z
GUI server → http://0.0.0.0:8080/
```

### Terminal 2 — MITM job engine
```bash
cd specter
sudo python3 mitmserver.py
```

> `sudo` is required for both — iptables and raw packet injection need root.

---

## Step 9 — Open the GUI from your Windows or macOS browser

1. Find the Kali VM's IP address (from Step 5):
   ```bash
   ip addr show | grep "inet "
   ```
   Example output: `inet 192.168.1.42/24`

2. On your **Windows or macOS** machine, open a browser and go to:
   ```
   http://192.168.1.42:8080
   ```

3. Log in with the password you set in Step 7

4. The Specter dashboard opens in your browser — running on Windows/Mac,
   attacking from Linux.

---

## Step 10 — Configure and start an attack

1. Click **Jobs** in the sidebar
2. Click the **Feeds** tab — configure SSLStrip (port `10000`)
3. Click the **Vectors** tab — configure ARP Cache Poisoning
   - Enter your gateway IP (e.g. `192.168.1.1`)
   - Enter ARP rate (e.g. `8` — sends a poison packet every 8 seconds)
4. Click **Start** in the top bar
5. Watch hosts appear in the **Hosts** feed as devices are intercepted
6. Captured credentials appear in the **Loot** feed in real time
7. Click **Export** to download a CSV of all captured credentials
8. Click **Stop** to end the attack — the engine re-ARPs the network automatically

---

## Troubleshooting

### VM has a 10.0.2.x IP instead of 192.168.x.x
The adapter is still in NAT mode.  Shut down the VM, go back to Step 4, and
change it to Bridged Adapter.

### Browser can't reach the VM's IP
- Check the VM firewall: `sudo ufw status` — if active, run `sudo ufw allow 8080`
- Make sure you used `--global` when starting specter.py
- Ping the VM from Windows/Mac: `ping 192.168.1.42`

### "mitmdump not found" error
```bash
pip3 install mitmproxy
```

### "iptables: command not found"
```bash
sudo apt install -y iptables
```

### "scapy" import errors
```bash
sudo pip3 install scapy
```

### ARP poisoning has no effect
- Confirm bridged mode is set correctly
- Confirm you are on the same subnet as the target devices
- Run `ip route` and confirm the gateway matches what you entered

### macOS M1/M2/M3 chips
VirtualBox support for Apple Silicon (ARM) is still experimental.
The better option on M-series Macs is **UTM** (free, https://mac.getutm.app/)
with the Kali Linux ARM image from https://www.kali.org/get-kali/#kali-arm.
All steps above apply — just use UTM instead of VirtualBox.

---

## Architecture summary

```
┌─────────────────────────────┐      ┌──────────────────────────────────┐
│  Windows or macOS host      │      │  Kali Linux VM (Bridged)         │
│                             │      │                                  │
│  Chrome / Firefox           │      │  specter.py     (GUI server)     │
│  http://192.168.1.42:8080 ──┼──────┼▶ Flask + React dashboard        │
│                             │      │                                  │
│  You see the dashboard,     │      │  mitmserver.py  (attack engine)  │
│  manage jobs, view loot     │      │  ├─ iptables (traffic redirect)  │
│                             │      │  ├─ mitmdump  (HTTPS strip)      │
└─────────────────────────────┘      │  ├─ arpmitm   (ARP poisoning)   │
                                     │  └─ harvester (cred capture)     │
                                     │                                  │
                                     │  192.168.1.42  ←  real LAN IP   │
                                     └──────────────────────────────────┘
                                                    │
                                              LAN / Wi-Fi
                                                    │
                                     ┌──────────────────────────────────┐
                                     │  Other devices on network        │
                                     │  192.168.1.x  (victims)         │
                                     └──────────────────────────────────┘
```

---

## Quick reference — commands to run every session

```bash
# Inside the Kali VM

# Terminal 1 — start the GUI
cd specter && sudo python3 specter.py --global

# Terminal 2 — start the attack engine
cd specter && sudo python3 mitmserver.py

# To rebuild the frontend after any JS changes
cd specter && make build

# To run the test suite
cd specter && make test
```

---

*Specter is for authorised security testing only.
Only use on networks you own or have explicit written permission to test.*
