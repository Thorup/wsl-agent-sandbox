# Network, VPN & Docker Quick Diagnostics

[← Back to README](../README.md)

Use this guide when `wsl-agent-sandbox`, another WSL2 distro, `localhost` forwarding, or Docker Desktop starts acting up—especially when switching between multiple VPNs during the day.

The goal is simple: **check which layer is actually stuck in ~2 minutes before rebooting Windows**, and verify your assumptions quickly.

---

## 1. Why One Sandbox Can Affect Other WSL Distros & Docker

- **One shared WSL2 Linux kernel:** Every WSL2 distro on your PC (`wsl-agent-sandbox`, your normal dev distro, and `docker-desktop`) runs inside **one shared Hyper-V VM**. They share the same network interfaces (`eth0`, `loopback0`), `127.0.0.1` ports, routing rules (`ip rule`), firewall (`nftables`), connection tracking (`nf_conntrack`), and `/mnt/wsl` mount space.
- **Frequent VPN switches leave stale state:** Switching between corporate VPNs changes Windows IPs, DNS servers, MTUs, and routes repeatedly. Because `systemd` keeps the shared WSL2 VM alive in the background, stale rules, mounts, or DNS listeners can build up across the day.
- **A full Windows reboot clears everything at once**, which is why rebooting seems to fix it—even when only the WSL2 VM or Docker Desktop needed a reset.

---

## 2. Step 1 — Isolate the Layer Before Rebooting (2-Minute Split Test)

Next time a network or Docker blip happens, test this **before** restarting Windows:

1. In PowerShell, reset only the shared WSL2 VM and restart Docker Desktop:
   ```powershell
   wsl --shutdown
   ```
   Then restart Docker Desktop (or wait for it to come back up).
2. **If everything works again:** The problem was inside the shared WSL2 VM or Docker Desktop bridge—**not** Windows itself.
3. **If Windows browser, VPN, or Windows-only `localhost` is STILL broken while WSL is stopped:** Windows networking (HNS / VPN client drivers) is stuck, so a VPN client reconnect or Windows reboot is actually needed.

---

## 3. Step 2 — Run These Quick Checks Next Time a Blip Happens

Run these **before** `wsl --shutdown` so you can see what went wrong.

### Windows PowerShell Checks

```powershell
# 1. Check which WSL distros are running together in the shared VM
wsl --list --verbose

# 2. Check global .wslconfig (if present) for networkingMode, dnsTunneling, autoProxy, localhostForwarding
$wslCfg = Join-Path $env:USERPROFILE '.wslconfig'
if (Test-Path $wslCfg) { Get-Content $wslCfg } else { Write-Host "No global .wslconfig" }
```

Also check Docker Desktop:
- **Settings → Resources → WSL Integration**: confirm `wsl-agent-sandbox` is **OFF**.
- **Settings → Resources → Resource Saver**: **disable Resource Saver** (recommended) so idle pauses with zero running containers do not tear down the `dd-upstream.sock` bind mount.

### WSL Root Bash Checks

Run from either `wsl-agent-sandbox` or your other WSL distro as root (`wsl -d wsl-agent-sandbox -u root`):

```bash
# 1. Check mirrored-mode loopback policy rules (look for pref 0 / 0x2604 or duplicate rules)
ip -4 rule show
ip -6 rule show

# 2. Check active firewall tables (look for wsl_agent_sandbox_* and wsl_agent_sandbox_shared)
nft list ruleset

# 3. Check who owns DNS stub ports (127.0.0.53 / 127.0.0.54) and proxy ports (3128 / 3129)
ss -tulpn | grep -E ':(53|3128|3129)\b'

# 4. Check DNS servers configured inside the sandbox
cat /etc/resolv.conf

# 5. Check for stacked Docker socket mounts or leftover box-binds mounts
findmnt | grep -E 'box-binds|dd-upstream|resolv\.conf'

# 6. Check whether the sandbox firewall is dropping VPN or corporate traffic
journalctl -k --grep='wsl-agent-sandbox-drop' -n 50 --no-pager
```

---

## 4. Step 3 — Quick Decision Table (Verify Your Assumptions)

| Assumption / Symptom | What to Look For in Step 2 | Confirmed? | Immediate Workaround / Next Step |
| :--- | :--- | :--- | :--- |
| **Sandbox rules broke `localhost` in my other WSL distro** | `loopback0` exists, and `ip rule` / `nft list ruleset` shows `pref 0 ... 0x2604` or `wsl_agent_sandbox_shared` | Yes, if clearing WSL fixes the other distro | Run `wsl --shutdown` to clear shared kernel rules; test the other distro with `wsl-agent-sandbox` stopped. |
| **Two WSL distros are fighting over DNS (`127.0.0.53:53`)** | `ss -tulpn` shows `systemd-resolved` on `127.0.0.53:53` while both distros are running | Yes, if DNS breaks when one distro starts/stops | Disable/stop `systemd-resolved` inside `wsl-agent-sandbox`, or run `wsl --shutdown`. |
| **DNS inside sandbox broke after switching VPNs** | `/etc/resolv.conf` points to an old IP, or shows `10.255.255.254` while `.wslconfig` has `dnsTunneling=false`, or corporate short names fail | Yes, if `getent hosts <host>` fails while Windows works | Check `.wslconfig` (`dnsTunneling=true` in mirrored mode) and run `.\box.ps1 up` or `.\box.ps1 apply`. |
| **Corporate VPN / Zscaler / Tailscale / WARP traffic is dropped in sandbox** | `journalctl -k` shows `[wsl-agent-sandbox-drop]` for `10.x`, `172.16-31.x`, `192.168.x`, or `100.64.x` | Yes, if drops match your VPN subnet | Expected default from `network.blockedCidrs`. Keep blocked if unneeded, or adjust `network.blockedCidrs` / `allowedHostPorts` in `box.local.json`. |
| **Docker `502 Bad Gateway`, `dd-upstream.sock: connection refused`, or stacked socket mounts** | `findmnt` shows no or multiple `dd-upstream.sock` mounts, `ls -l /run/box-root/mnt-wsl/box-binds/dd-upstream.sock` shows a 0-byte regular file, or `docker ps` fails after Docker Desktop idled/restarted | Yes, if `dd-upstream.sock` is stale, unmounted by Resource Saver, or duplicated | Run `.\box.ps1 up` to refresh the bridge, and disable **Docker Desktop → Settings → Resources → Resource Saver** to prevent idle disconnects (or run `wsl --shutdown` + restart Docker Desktop if mounts are stuck). |
| **Docker Desktop WSL Integration conflict** | `wsl-agent-sandbox` is **ON** in Docker Desktop WSL Integration, or `/var/run/docker.sock` doesn't point to `/run/docker-policy/docker.sock` | Yes, if toggled ON in Docker Desktop | Turn **OFF** WSL Integration for `wsl-agent-sandbox` (`docker-policy-proxy` connects automatically). |
| **Port `3128` / `3129` clash with local VPN proxy** | `ss -tulpn` shows another process listening on `127.0.0.1:3128` (e.g., `cntlm`, `px`, Squid) | Yes, if `apply-policy.sh` reports port `3128` squatting | Use `-Profile <name>` or set a different `agentUser.uid` (`23000`–`27948`) in `box.local.json` to move proxy ports. |
| **Global `.wslconfig` mismatch (`nat` vs `mirrored`)** | `%USERPROFILE%\.wslconfig` sets `networkingMode=nat` on a multi-VPN machine (e.g., copied from `examples/wslconfig.optional.ini`) | Yes, if VPN breaks across all WSL distros | Switch `.wslconfig` to `networkingMode=mirrored` (with `dnsTunneling=true`, `autoProxy=true`) and run `wsl --shutdown`. |

---

## 5. Quick Recovery Commands (Fastest to Full Reset)

1. **Refresh sandbox host IPs & Docker socket bridge (no downtime for other distros):**
   ```powershell
   .\box.ps1 up
   ```
2. **Reset shared WSL2 VM kernel, routing rules, and mounts (no Windows reboot):**
   ```powershell
   wsl --shutdown
   ```
   *(Then restart Docker Desktop.)*
3. **Full Windows reboot:**
   Only needed if Windows-only networking (HNS, `wslrelay`, or VPN client drivers) stays broken even after `wsl --shutdown`.
