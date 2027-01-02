<img src="ezyopn/web/icon-180.png" width="90" alt="EzyOpn icon">

# EzyOpn

[![CI](https://github.com/massan71/ezyopn/actions/workflows/ci.yml/badge.svg)](https://github.com/massan71/ezyopn/actions/workflows/ci.yml)

English · [Italiano](README.it.md)

A simple app to see, govern and defend your network with [OPNsense](https://opnsense.org), from your phone or computer. In English, with Italian as an option.

<p align="center"><img src="docs/computer.png" width="680" alt="EzyOpn on a computer, with the vertical menu on the left"></p>

<table>
<tr>
<td align="center" valign="top"><img src="docs/home.png" width="220" alt="Home with traffic, summary and alerts"><br><b>Home</b></td>
<td align="center" valign="top"><img src="docs/dispositivi.png" width="220" alt="List of devices with network, address and state"><br><b>Devices</b></td>
<td align="center" valign="top"><img src="docs/pausa.png" width="220" alt="Page of a device with the Internet paused"><br><b>Internet pause</b></td>
</tr>
<tr>
<td align="center" valign="top"><img src="docs/ettore.png" width="220" alt="Ettore proposes a rule from a sentence"><br><b>Ettore</b></td>
<td align="center" valign="top"><img src="docs/regola-nuova.png" width="220" alt="Summary of a rule before applying it"><br><b>Guided procedure</b></td>
<td align="center" valign="top"><img src="docs/regole.png" width="220" alt="A rule on trial waiting for confirmation"><br><b>Rule on trial</b></td>
</tr>
<tr>
<td align="center" valign="top"><img src="docs/persone.png" width="220" alt="Groups with one-tap pause and time used today"><br><b>People and groups</b></td>
<td align="center" valign="top"><img src="docs/traffico.png" width="220" alt="Traffic of the last 24 hours per device"><br><b>Traffic</b></td>
<td align="center" valign="top"><img src="docs/filtri.png" width="220" alt="Filter switches by category"><br><b>Filters</b></td>
</tr>
<tr>
<td align="center" valign="top"><img src="docs/trappola.png" width="220" alt="The trap, with the visitors of the last seven days"><br><b>Trap</b></td>
<td align="center" valign="top"><img src="docs/accessi.png" width="220" alt="Who logged in to OPNsense and what was changed by hand"><br><b>Access to OPNsense</b></td>
<td align="center" valign="top"><img src="docs/sicurezza.png" width="220" alt="Security checks, with what to fix first"><br><b>Checks</b></td>
</tr>
</table>

<sub>Screens with made-up data.</sub>

**See**

- **Devices and traffic:** who is on the network, how much data they exchange every hour and where it goes, with charts of the speed in use and of the traffic per device.
- **Statistics:** DNS requests and how many the filters stop, firewall blocks by reason, device and port ([screen](docs/statistiche.png)).
- **Visited sites:** which sites each device asks for, with «Block» and «Allow» next to them; off until you turn it on ([screen](docs/siti.png)).
- **Status:** one line per feature, working, off or stopped, with the reason and how to fix it ([screen](docs/stato.png)). It alerts you if something stays down.
- **Backup:** every night and before every update, encrypted with a phrase only you know.
- **Site alerts:** tells you if a device asks for adult sites, betting, piracy or other lists, including yours. From the alert you block the site or the whole list ([screen](docs/avvisi-siti.png)).
- **ntopng signals:** with the optional plugin, alerts you about known malware, data hidden in DNS, sites with random names, and suggests blocking the site or address. Uncertain signals, which in a home are almost always false alarms, stay in the history and alert you only if the device also gave a serious one.
- **Alarms:** new devices, a camera sending far more than usual, places never seen, unusual times, contacts at regular intervals, connections open for hours, external DNS, open ports, data limit, outages ([screen](docs/allarmi.png)).
- **Internet line:** latency, losses, history of outages and speed test ([screen](docs/linea.png)).
- **Live map:** the world with open connections in blue and stopped ones in orange, as they happen. Tap a country to see who is talking to it. Addresses are located at home, with the [free list](https://github.com/sapics/ip-location-db) of countries downloaded whole the first time you open it.
- **Where the traffic goes:** the destinations of each device, with port and amount, or only the outgoing ones.
- **Untouchable and Bittorrent OK:** two switches per device. The first prevents stopping it by mistake, the second removes the false alarms of those who use BitTorrent.
- **Omada Wi-Fi and switches:** where each device is, with what signal, and an alert if an access point or a switch is unreachable.
- **Phone:** if you have a FRITZ!Box, it says whether each number works and alerts you when it drops and when it comes back.

**Govern**

- **Pause and block:** cut the Internet on a device for an hour, or block it completely.
- **People and groups:** one-tap pause, schedules and maximum time per day.
- **Modes:** Night, Guests and Holiday, by hand or on a schedule.
- **Quarantine:** newcomers stay isolated until you accept them.
- **Filters:** ads, dangerous sites, social media, games, video, adult, betting. For the whole home or per group.
- **Countries:** blocks the whole home's connections to the countries you choose, with excluded devices, a two-minute trial and charts per country.
- **Rules:** a guided procedure in five steps. Every rule starts on trial and turns itself off unless you confirm it. EzyOpn points out useless or conflicting ones.
- **Getting in from outside with Tailscale:** turn it on, connect the account and choose the networks from the app, without opening ports. It uses OPNsense's `os-tailscale` plugin ([screen](docs/vpn.png)).
- **OPNsense console:** an SSH terminal in the app, optional and only from the home network.
- **Going out through a VPN:** with the optional plugin you choose provider, country and devices, or the whole home, without leaving the app. If the VPN goes down, nobody goes out over the normal line. Otherwise you use a VPN already set up in OPNsense.

**Defend**

- **Protection:** blocks known dangerous addresses, with the lists of [Red Pill](https://github.com/massan71/breach-monitor) and others and with CrowdSec. It alerts you if a device scans, and reads Suricata's alerts on malware and known flaws. You can block an address or a whole network by hand.
- **Checks:** ports open from the Internet, exposed devices, OPNsense updates, and what to fix first.
- **[Trap](#plugin-trap), optional:** a fake Windows Server with IIS, an MCP server and an AI model, closed in a container that cannot open connections. It exposes who is snooping at home and, if you open it to the Internet, who attacks from outside. It recognises AI agents by how they behave and by the public signatures of [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections), updated every day.
- **Defense items to review:** EzyOpn suggests blocking the networks most attackers come from, explains why and waits for your decision. Claude can propose a block too.
- **Shield:** blocks by itself, for a limited time, whoever attacks the trap. Off until you turn it on.
- **Who they are:** the name behind each attacker's address, whether VirusTotal already knows it, and whether the same tool came from other addresses.
- **[MISP](#misp), optional:** whoever attacks the trap becomes an event in your MISP, and the addresses it reports are compared with the log in Splunk.
- **Blocklist, optional:** the attackers' addresses, published for Red Pill and for anyone's firewall.
- **[Impostors](#impostors):** an alert if someone inside the home pretends to be the router, a DHCP server or another device.
- **[Access to OPNsense](#access-to-opnsense):** who gets into the firewall and what is changed without EzyOpn, with an alert for logins from a new device or from the Internet.
- **[Seen from the Internet](#seen-from-the-internet-stolen-passwords-devices-without-updates):** the ports Shodan knows on your address, and those you did not open.
- **Devices without updates:** which ones no longer get security fixes, and which models have flaws already used in attacks.
- **Confirmed attack:** an alert if a device at home looks up an address used to check that an attack worked.
- **Network scan:** open ports and services of all devices, with an alert when a new one appears.
- **Security check** of a device with Nuclei: known flaws and factory passwords, optional.
- **[Two-step verification](#two-step-verification)** for the app and the OPNsense console, and a check that your password is not among the stolen ones.

**Connect**

- **Ettore:** the copilot, with the Ollama API. It answers your questions about the network and prepares rules. It writes nothing on its own.
- **Recognition** of the device type with Fingerbank, optional.
- **Encrypted DNS** with the provider you choose, even for devices set to another DNS.
- **Fixed IP** for devices and **OPNsense update** with a restore point.
- **Smooth line** even during downloads, **slow line** instead of the pause, **emergency access** and **safe search**.
- **Optional plugin: event log**, with search by word, name, address and period: blocks, alarms and changes of the last few months. Light with VictoriaLogs, or full with [Splunk](#plugin-event-log-in-splunk): attack map, cards of attackers and devices, ready alerts that reach your phone, a guide with ten exercises.
- **Optional plugin: apps used** by each device and person ([screen](docs/app.png)).
- **Notifications** on your phone with ntfy, **Home Assistant and Alexa**, **Claude** through MCP, **SIEM** in ECS, CEF or syslog.

Freshly installed, it only reads. Everything that changes the network is enabled separately. It uses the official API and Python's standard library, with no other dependencies.

> In use on a real system with OPNsense 26.7: installation, app, pause, rules, traffic, line, DNS filters, visited sites, country block, lists of dangerous addresses, CrowdSec, Suricata, ntopng plugin, Fingerbank, encrypted DNS, FRITZ!Box phone line, reading from Omada, notifications, Ettore, Tailscale, VPN plugin, trap and shield, VirusTotal checks, blocklist for Red Pill, MISP connection, access to OPNsense, watch on impostors, event log in Splunk with alerts on the phone, backup, and the connection with Claude. Tested so far only with simulated systems: real impostors, answers from Shodan and Pwned Passwords, two-step verification with a real phone, comparison of MISP's addresses in Splunk, ready-made lists, Omada commands, fixed IPs, OPNsense update, safe search, emergency access, smooth and slow line, home clock, network scan, lists with addresses and in rules, groups, modes, quarantine, per-device VPN, VirusTotal reports, device checks with Nuclei, investigations with Claude, Home Assistant and Cloudflare tunnel. If something is wrong, open an issue.

EzyOpn is an independent project, not affiliated with OPNsense or Deciso.

## 1. Prepare OPNsense

In System > Access > Users create the user `ezyopn` with only these permissions:

- `Diagnostics: ARP Table`
- `Lobby: Dashboard`
- `System: Deny config write`

Then generate an API key for it: you download a file with `key` and `secret`.

## 2. Install on Proxmox

In the shell of the Proxmox node paste:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)"
```

The script creates an unprivileged Debian LXC (1 core, 512 MB, 4 GB), installs EzyOpn and guides you through the setup: OPNsense address, key, SIEM and app password. As always with scripts from the network, [read it](proxmox.sh) before running it.

To accept all the suggested values without questions add ` -- auto` at the end of the command: it uses `vmbr0` with DHCP and leaves the setup for later.

If OPNsense is not ready yet, answer `later`: the container stays installed and you complete the setup another time.

The container needs an address that does not change: choose a fixed IP, or reserve the one assigned by DHCP.

## 3. Turn on the logs

In OPNsense, System > Settings > Logging > Remote, add a destination: transport UDP(4), application `filterlog`, the container's IP, port 5514. Blocks appear only for rules that have logging enabled.

## 4. Open the app

Go to `https://CONTAINER-IP:8787`. The browser warns you because the certificate is self-signed: you can use your own by changing `cert_file` and `key_file`. Do not open this port to the Internet.

The app is in English. To switch to Italian: Settings, Language. The choice also applies to notifications, Ettore, Claude and the command line.

If the container is on a network reachable only from Proxmox, open a tunnel from your PC and use `https://localhost:8787`:

```bash
ssh -L 8787:CONTAINER-IP:8787 root@PROXMOX-IP
```

## 5. Enable pause, block and rules

In OPNsense edit the `ezyopn` user: remove `System: Deny config write` and add `Firewall: Rules`, `Firewall: Alias: Edit` and `Diagnostics: Show States`. Then, from the Proxmox node:

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-control
```

How it behaves:

- It only touches what it creates: rules described as `EzyOpn: …` and lists named `ezyopn_…`. Its key, however, can change every rule: protect the container.
- A new rule stays on trial for two minutes. If it locks you out and you do not confirm it, it turns itself off.
- It refuses rules that would block OPNsense or EzyOpn itself.
- It recognises devices by MAC. A phone with a random MAC can slip through if it changes it.
- Traffic between devices on the same network does not go through OPNsense and cannot be blocked from here.
- Schedules and end times are handled by EzyOpn: if the container is off, the rules stay as they are.
- Pausing closes open IPv4 connections; IPv6 ones already open may last a little longer.
- Sites are blocked by address: with social media and video the block is partial.

Every change also stays in OPNsense's history, System > Configuration > History. To remove everything: `ezyopn --disable-control`.

## 6. Enable Ettore

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-ai
```

It works with Ollama on your network (on its computer set `OLLAMA_HOST=0.0.0.0`) or with the online service `https://ollama.com` and a key. It receives device names, IPs and manufacturers, blocks, alarms and rules; never MACs, keys or passwords. With the online service this data leaves your home.

Ettore can only propose. Every proposal goes through the same checks as the guided procedure and you apply it. It can still make mistakes, especially with small models: always read the summary.

### Investigations with Claude, optional

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-claude
```

It adds the **Investigate** button to alerts ([screen](docs/indagine.png)). Claude reads what the network recorded about that device, says whether the alert is harmless, to verify or serious, explains why and suggests what to do. Block proposals are valid only for sites and addresses present in the data, and you apply them.

- **Data:** Anthropic receives the alert, protection events, traffic volumes, IP, manufacturer and known problems of the device. Names of people and devices become codes. MACs, the site log and app usage are not sent.
- **Key:** enter it in the app, on the Claude page, or with the command above. The app checks it and saves it in a file only the service reads: it cannot be read back and does not go into backups or logs. It can be changed only from the home network or the VPN, with https and password. The one given with the command stays among the container's secrets instead, which the encrypted backups include.
- **Cost:** it needs an API key from [platform.claude.com](https://platform.claude.com), pay per use. Estimate per investigation, at December 2026 prices: less than 1 US cent with Haiku 5.5, 5-11 with Sonnet 5.6, 9-22 with Opus 5.6, 18-44 with Fable 5.2. The app shows the estimate before and the cost after, and stops at the monthly cap you choose.
- **When:** only if you press the button. If you also have Ollama, questions to Ettore stay with it. Without Claude, Ollama does the investigations.

**Sentinel.** You turn it on from the Claude page and then it works on its own: it does a round every 6, 12 or 24 hours and when an alert that matters arrives. Claude chooses what to read, then writes a report; you get a notification only if there is something new to verify. It also writes the morning summary, if you chose its time in Settings: it reuses a round from the last two hours, or does the regular one at that time.

- **Proposals:** blocking an address, pausing or isolating a device. None is applied without your approval; if you reject one, it is not repeated for seven days.
- **Data:** names of people and devices become codes; MACs, visited sites and site alerts do not go out.
- **Cost:** it uses at most 80% of the monthly cap, with at least half an hour between two automatic rounds and no more than 12 a day. The page shows the cost of each round.

### Checks with VirusTotal, optional

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-virustotal
```

It adds the **Check on VirusTotal** button to alerts about an address or a site: it says how many engines consider it dangerous. On the Protection page you can check any address and turn on the automatic check, off at first: it checks protection alerts and ntopng's uncertain signals, and turns the latter into an alarm if at least three engines confirm them.

- **Data:** VirusTotal only receives the address or the site name, never the device. No files are sent, nor site alerts. With the automatic check, names of sites contacted at home may be sent, if they raised a signal.
- **Limits:** it needs a free key, for personal use only. The free plan allows 4 lookups a minute and 500 a day: by itself EzyOpn uses at most 2 a minute and 300 a day, and keeps every answer for a day.
- **Verdict:** «no reports» does not mean safe, and one or two engines are often a mistake. EzyOpn blocks nothing by itself.

## 7. The other features

They use the permissions already given for rules, plus these optional ones:

| Permission for the `ezyopn` user | What it is for |
| --- | --- |
| `Services: Unbound` | Filters, DNS statistics and site log |
| `Firewall: NAT: Destination NAT` | Seeing forwarded ports, in Security. With the VPN plugin, sending DNS requests through the tunnel too |
| `Services: Intrusion Detection` | Turning on Suricata and reading its alerts, in Protection |
| `Tailscale` (appears after installing `os-tailscale`) | Managing Tailscale, in VPN |
| `System: Gateways` | The VPN plugin: creating its gateway |
| `Interfaces: Assign network ports` | The VPN plugin: assigning its card. Needed only to install and remove it, then it is better to take it away |
| `Diagnostics: NDP Table` | Counting IPv6 traffic too |

OPNsense has no read-only permissions for these pages: each one also allows changing them. If one is missing, the app says so and the rest works.

**People, modes, quarantine.** Schedules, limits and modes are applied by EzyOpn. Time per day is an estimate: it counts the half minutes in which a device exchanges at least 150 kB, in the background too. With quarantine a new device can use the network for a few tens of seconds before being isolated, and it is never isolated from its own local network.

**Filters.** They use Unbound's lists and apply only to whoever uses the OPNsense DNS. Games and video are short lists by EzyOpn. A group's filters follow the IPv4 addresses of its devices: whoever asks the DNS over IPv6 only gets those of the whole home.

**Visited sites.** The log reads Unbound's statistics: they are turned on in OPNsense, Reporting, Unbound DNS. It is off at first, lasts three days (or one, or seven) and is deleted when you turn it off. It does not go to Ettore, Claude or the SIEM; the sites you choose to block or allow do appear in the history of changes. OPNsense keeps the requests on its own for seven days. It shows the names asked to the DNS, not the pages read. Tell the people who live in the home before turning it on.

**Network scan.** From the Security section. It tries over a thousand TCP ports on every connected device, at a slow pace, and recognises the service that responds; it points out dangerous ones, such as Telnet, or a database that responds without a password. The first time is the reference, then it alerts you about new ports. With Nuclei enabled it also looks for known flaws and factory passwords, only where something is open. It starts when you ask or, if you want, one night a week. It does not use Nmap: its licence is not compatible with EzyOpn's. OPNsense, EzyOpn, printer ports and the devices you exclude are left out.

**Ports to the Internet.** In Security: it opens a port to a device for an hour, a few hours, a week or without an end time, or only for one address. When time is up it closes it, together with that device's ongoing connections; if EzyOpn is off at that moment, it stays open until it starts again. It needs the `Firewall: NAT: Destination NAT` permission. Those made by hand are shown and left alone. IPv4 only.

**Log destination.** From Settings, EzyOpn address: it can create the log destination in OPNsense, or keep the one made by hand up to date if you ask, so if EzyOpn changes address the logs follow it. It needs the `System: Settings: Logging` permission. With `--disable-control` the destination stays as it is.

**Fixed IP address.** On a device's page: it creates a reservation in the OPNsense DHCP, Kea or Dnsmasq. It needs the `Services: DHCP: Kea(v4)` or `Services: Dnsmasq DNS/DHCP: Settings` permission. Reservations made by hand are shown but left alone.

**OPNsense update.** From Settings: it checks, shows what changes, creates a restore point (if OPNsense is on ZFS), installs and verifies that it comes back up. Major versions are done from OPNsense. It needs the `System: Firmware` and `System: Snapshots` permissions. **The first is a powerful permission:** whoever had EzyOpn's key could install programs on OPNsense, and so control it completely. Without it, the app works all the same and you update from OPNsense.

**Safe search.** A switch on the Filters page, for the whole home: it uses Unbound's feature for Google, YouTube, Bing, DuckDuckGo and the other engines OPNsense knows. Turning it off brings back the previous setting.

**Emergency access.** From a device's page: for 15 minutes, one hour or four, pauses, blocks, rules, lists, countries and DNS filters do not apply. Whoever goes through the VPN keeps using it. Skipping the DNS filters too needs the `Firewall: NAT: Destination NAT` permission: during that time the device uses Quad9's unfiltered DNS.

**Smooth line and slow line.** They use OPNsense's Traffic Shaper and the `Firewall: Shaper` permission. «Smooth line», on the Line page, shares the line fairly with FQ-CoDel, so a download does not ruin video calls and games; it starts from 90% of the measured speed and, if the Internet stops responding, it goes back. «Slow down» takes a device, or a group whose time is up, to 1 Mbit/s; the home network stays fast. With Shaper rules made by hand the smooth line does not turn on.

**Home clock.** From Settings: requests for the time to the Internet reach OPNsense (IPv4 only, `Firewall: NAT: Destination NAT` permission).

**Notes and remote power-on.** On each device's page. Power-on uses Wake-on-LAN and works only on EzyOpn's own network.

**Encrypted DNS.** From the Filters page. Unbound sends requests to a provider with DNS over TLS: Quad9, DNS4EU, Cloudflare, Google or your own. Your operator no longer sees which sites you look up, the provider does; filters still apply. EzyOpn first tests the provider, certificate included, then checks that the home still resolves names, otherwise it goes back. If «Use System Nameservers» is on in OPNsense, or there is already a DNS over TLS for all sites, it tells you and touches nothing. «Send everyone to the home DNS» also redirects devices set to another DNS (IPv4 only) and needs the `Firewall: NAT: Destination NAT` permission.

**Lists.** In Alarms, Choose, Sites to watch. A list of yours can contain sites, IP addresses and networks, written by hand or taken from a web address, with optional ports. You can block it for the whole home or for a group, use it in a rule for one device and on a schedule, use it only for alerts, or mark it «I trust it» to turn off the protection alerts about it. From an alert or from visited sites you add an entry with one tap. Sites are stopped by the DNS, so they change within a couple of minutes and whoever uses another DNS gets around them; addresses are stopped by the firewall, up to 10,000 per list. The ready-made ones include the Tor network ([FireHOL](https://github.com/firehol/blocklist-ipsets)), newborn sites with a random name ([HaGeZi](https://github.com/hagezi/nrd)) and Apple's Private Relay: they are off at first.

**More ready-made lists.** In Filters, or next to yours: a switch turns them on and blocks them for the whole home; they stay off until you choose them. «Red Pill» stops the sites used by malware in the last seven days, seen by ThreatFox, and turns on alerts too. They come from [OISD](https://github.com/sjhgvr/oisd) (GPL-3.0), [StevenBlack](https://github.com/StevenBlack/hosts) (MIT), [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0), [Echap](https://github.com/AssoEchap/stalkerware-indicators) and [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists) (public domain). EzyOpn only contains their addresses, not the files.

**Site alerts.** Off at first: they are turned on from Alarms, Choose, Sites to watch. EzyOpn downloads the lists by [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0) and does the comparison itself; it needs Unbound's statistics, not the site log. You can add up to 20 lists, from an https address or written by hand. One alert per day per device and per list, kept for seven days. The site name and the device do not go to ntfy, webhook, SIEM or Ettore; to Claude only if you turn on «Can read site alarms». Tell the people who live in the home before turning them on.

**CrowdSec.** Optional, with a free account. You create the `crowdsec` alias, with the credentials, in OPNsense: the steps are in Protection. EzyOpn only checks that it exists and does not read the credentials.

**Countries.** The address list is needed, which OPNsense downloads with a free [MaxMind](https://docs.opnsense.org/manual/how-tos/maxmind_geo_ip.html) key: it is set in Firewall, Aliases, GeoIP settings. EzyOpn neither reads nor shows the key. What counts is where the server is, not who runs it. Italy cannot be blocked.

**Protection.** The lists ([Red Pill](https://github.com/massan71/breach-monitor), Spamhaus DROP, Emerging Threats) are downloaded by OPNsense. Of Red Pill only addresses with a confidence of 75 or more are blocked, without Tor exits; EzyOpn also uses it to say which threat it is, with a comparison done at home. Suricata starts in alert-only mode, on the home side, with few rule groups; if you already used it, EzyOpn reads the alerts and changes nothing. Traffic between devices on the same network is not visible, and encrypted traffic is not opened.

**EzyOpn address.** It is changed from Settings. The new one is tried for five minutes next to the old one and stays only if you confirm it by opening the app from there. Notification links always follow the current address; in OPNsense's remote logs, instead, it must be changed by hand. From then on the container's network is decided in the app and Proxmox no longer rewrites it: to go back to Proxmox's settings delete `/etc/network/.pve-ignore.interfaces` in the container and restart it.

**Backup.** It is turned on from Settings with a secret phrase of at least 12 characters. It contains configuration, keys, names, groups, rules and settings; not statistics, the site log and the app password. EzyOpn does not keep the phrase: if you lose it, the backups cannot be opened. The container keeps the last seven nights, three from before updates and three made by hand. To have them on another disk of the node too, in the Proxmox shell (change the path):

```bash
mkdir -p /mnt/other-disk/ezyopn
chown $((100000 + $(pct exec 105 -- id -u ezyopn))) /mnt/other-disk/ezyopn
pct set 105 -mp0 /mnt/other-disk/ezyopn,mp=/backup
pct reboot 105
```

The OPNsense configuration is optional: it needs the `Diagnostics: Configuration History` permission, which allows reading all of it, passwords included, and putting back an old one. Backing up the virtual machine with Proxmox (Datacenter, Backup) saves OPNsense entirely without giving this permission, and is the simplest choice.

To restore: `pct push 105 backup.bak /root/backup.bak` and then `pct exec 105 -- /usr/local/sbin/ezyopn --restore /root/backup.bak`.

**Going back to the previous version.** If an update does not respond, EzyOpn goes back by itself to the one before. If it responds but something is wrong, there is a button in Settings, Update.

**Tailscale.** Install the community plugin `os-tailscale` in OPNsense and give the `ezyopn` user the `Tailscale` permission. Then open VPN in the app: turn it on, sign in to your account with the link and approve the networks on login.tailscale.com. No key goes through EzyOpn. Whoever comes in appears to the network as OPNsense, so EzyOpn's per-device rules do not recognise them: access is limited from Tailscale. When you turn it off, EzyOpn removes the networks it added and puts back the settings it changed.

**OPNsense console.** In More, Console: an SSH terminal on OPNsense inside the app. It is off at first and is enabled only from the Proxmox shell:

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-console
```

First turn on Secure Shell in OPNsense (System, Settings, Administration), listening only on the LAN and with password login. The command shows the OPNsense fingerprint to compare: if it changes later, the console does not connect. It opens from the home network or with Tailscale, never from the Cloudflare entrance. Every time it asks for the app password, then the OPNsense one, which EzyOpn does not keep. One opens at a time and it closes after ten minutes without keys. Opening and closing stay in the history, commands do not. Whoever uses it can change everything in the firewall, without EzyOpn's protections. To remove it: `--disable-console`.

**VPN made by hand.** With the [plugin](#plugin-vpn) this step is not needed. Without it, first create in OPNsense the VPN, its gateway and the outbound NAT rule. If the gateway goes down, OPNsense uses the normal line; to avoid it enable «Skip rules when gateway is down» in Firewall, Settings, Advanced. An «Allow» rule created in the app comes first and goes out over the normal line.

**Traffic and line.** Traffic is calculated every 30 seconds from OPNsense's connections: very short ones may slip through. The line is measured with a connection to `1.1.1.1` and `8.8.8.8`; they are changed or turned off in `[line]`. The speed test runs once a day, or when you ask, and the frequency is changed on the Internet line page; its traffic is counted separately; the automatic one is turned off in Internet line, and is already off if you set a monthly data limit. It uses Cloudflare's servers and can use up to 3 GB.

### Device recognition

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-fingerbank
```

[Fingerbank](https://www.fingerbank.org) says what kind of device each one is. It needs a free key, only one for the whole home. EzyOpn listens to DHCP announcements with a separate service, which never answers anyone, and sends only the DHCP fingerprint and the first three pairs of the MAC. Never full names, addresses or MACs. Unknown fingerprints enter Fingerbank's archive.

It only sees the network the container is on. At first it knows only the manufacturer; it becomes precise when a device reconnects. The names you chose do not change. To turn it off and delete everything: `--disable-fingerbank`.

### Phone line

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-phone
```

Every minute it asks a FRITZ!Box on the home network, with TR-064, whether the VoIP numbers are registered with the operator. It alerts you after three failed readings in a row and when the number comes back. It only reads.

In the FRITZ!Box first allow access for applications (Home Network, Network, Network Settings) and create a user just for EzyOpn, without access from the Internet, with the telephony permission. Reserve for the box an address that does not change.

- **What «working» means:** the number is registered. It does not prove that every call goes through. For analogue and ISDN lines the state is not available.
- **If the Internet is down** the phone drops too: only the line alert arrives. If the FRITZ!Box does not respond, the state is unknown, not «broken».
- **With the VPN plugin** put the FRITZ!Box under «Never through the VPN»: many operators register the phone only from the home line.
- **Data:** the full number is visible only in the app. Alerts, SIEM, Ettore and Claude get the last four digits. The password stays in the container and does not travel in the clear; the box's answers, on the home network, are not encrypted.

To remove it: `--disable-phone`.

### Omada Wi-Fi and switches

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-omada
```

For those who have TP-Link Omada access points or switches with a controller at home, software or hardware. Every minute, without going through TP-Link's cloud, EzyOpn reads which access point or switch each device is connected to, signal, busy channels and state of the equipment.

In the controller open Settings, Platform Integration, Open API and create an app in «Client» mode with the **Viewer** role, limited to the home site. Excluding devices, using the guest network, restarting, updating and optimising need **Administrator** instead: whoever had that key could change the Omada configuration, so give it only if you need it. The procedure asks for address, Client ID and Client Secret, and has you compare the certificate's fingerprint.

- **Alerts:** after three failed readings in a row, and when the equipment comes back. Weak signal and crowded channels are shown on the page, without alerts. A restart requested by EzyOpn does not raise the alarm.
- **Quality and channels:** how many devices have good or poor reception, the trend over 24 hours for each access point, how busy each channel is and which access points use the same one. The history stays eight days in the container.
- **Events:** when an access point or switch disconnected, restarted or changed channel, read on the spot from the controller and not kept.
- **A device that drops or freezes:** Claude can read how it is connected (speed, signal, noise, power saving), its past connections with the reason and its events. Read on the spot from the controller, read-only and without hardware addresses.
- **Channel optimisation:** by hand, or automatic: between 3 and 5 at night, only if a channel has been crowded for long and every three days at most. It uses Omada's feature, which can change channel, width and power, even where you chose them yourself.
- **Guest network:** choose which network is the guest one, then turn it on for a time or without an end time. If an access point has a different name, password or VLAN from the others, EzyOpn leaves it alone. If EzyOpn is off when time is up, the network turns off when it starts again.
- **Omada controller:** once a day EzyOpn looks at TP-Link's download page, sending nothing from your home. If there is a new version it compares the requirements with your system; Java, MongoDB and free space are collected, read-only, by `plugins.sh` with `-- check omada`, also from another node of the cluster. It does not install the controller.
- **Restart and firmware:** one access point or switch at a time. EzyOpn looks for new versions once a day and alerts you; installation only starts from you.
- **Exclude from Wi-Fi:** from the page of a device connected to the Omada Wi-Fi. It stays off the whole network, not just the Internet, until you allow it again; emergency access does not allow it again. Whoever changes private Wi-Fi address can get back in. EzyOpn only allows back those it excluded.
- **If the controller is off** the state is unknown, not «broken»: access points keep working on their own.
- **Data:** the Client Secret stays in the container. Access point names and signal may reach Ettore and Claude, if you connected them.

To remove it: `--disable-omada`.

### Device checks

The container needs 1 GB of memory. In the Proxmox shell:

```bash
pct set 105 --memory 1024
pct exec 105 -- /usr/local/sbin/ezyopn --enable-nuclei
```

[Nuclei](https://github.com/projectdiscovery/nuclei) looks for known flaws and, if you want, factory passwords. You launch it from a device's page: it never starts by itself. EzyOpn uses about a thousand checks suited to a home instead of the whole archive, so 200-300 MB of memory and about a minute per web page of the device are enough. Those known to freeze devices, those that send reports to external servers and port 9100, which would make printers print, are left out.

It runs in a separate process with a temporary user, without access to EzyOpn's keys and data. The program is installed only if it matches the fingerprint written in the code here, and only checks signed by the project are valid. An old device may still freeze: use it only on your own devices. OPNsense is not checked from here. To remove it: `--disable-nuclei`.

## 8. Plugins

All optional: EzyOpn works without them. One command, from the shell of the Proxmox node, opens a menu that shows what is installed and lets you install, update or remove one or more plugins; from the same menu you set up the extras above (AI, notifications, VirusTotal, Omada and so on):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)"
```

Without the menu, add for example ` -- install logs trap`, ` -- update trap` or ` -- remove ntopng` at the end. For the menu in Italian add ` -- it`. Each plugin keeps [its own script](plugins), which also works alone.

| Plugin | What it adds | Memory |
| --- | --- | --- |
| [`trap`](#plugin-trap) | A fake server that exposes attackers | 384 MB |
| [`logs`](#plugin-event-log) | Event log with search, light: VictoriaLogs | 512 MB |
| [`splunk`](#plugin-event-log-in-splunk) | Event log with search, full: Splunk instead of VictoriaLogs | 6 GB |
| [`ntopng`](#plugin-app-usage) | Apps used by each device | 2 GB |
| [`gluetun`](#plugin-vpn) | VPN for the devices you choose | 512 MB |

### Plugin: VPN

It sends one, some or all devices out through your VPN subscription, with [gluetun](https://github.com/qdm12/gluetun): 23 providers, plus the WireGuard and OpenVPN files of any other. It needs OPNsense 26.7 or later, as a virtual machine on the same Proxmox node as EzyOpn, with changes already enabled (`--enable-control`).

It creates a service container (2 cores, 512 MB of memory, 4 GB of disk) and adds to OPNsense a network card on a dedicated bridge. If OPNsense does not see it at once, it must be restarted. Then give the `ezyopn` user the `Interfaces: Assign network ports` and `System: Gateways` permissions, and continue from the app, in VPN: one tunnel at a time, tested before turning it on.

- **If the VPN goes down,** whoever uses it stays without Internet until it comes back or you turn it off. This also holds for traffic allowed by an «Allow» rule created in the app.
- **Never through the VPN:** the devices in this list always go out over the normal line, even with «The whole home» and if the VPN goes down. For example home phones and alarm systems.
- **Rotation:** if you want, the exit address changes by itself every so many minutes (from 5 to a week), in the same country or in turn among several. At each change whoever uses the VPN is without Internet for a few seconds. It applies to all devices together and does not work with a custom VPN, which has a single server.
- **IPv6:** the tunnel only carries IPv4. The IPv6 to the Internet of whoever uses the VPN is blocked.
- **DNS:** normally OPNsense resolves names, over the normal line: filters work, but your operator can see them. Sending them through the tunnel hides them, but for those devices the DNS filters and the site log do not apply. It needs the `Firewall: NAT: Destination NAT` permission. The browsers' encrypted DNS goes through the VPN anyway.
- **Credentials:** they are written in the app and stay in the container. They cannot be read back and do not end up in logs, backups, Ettore or Claude.

Removing it first frees OPNsense, then deletes the container.

### Plugin: event log

It keeps firewall blocks, alarms and changes for months, and lets you search them from the app by word, name, address and period. It is the simplest choice if you do not already have a SIEM.

It uses [VictoriaLogs](https://github.com/VictoriaMetrics/VictoriaLogs) (Apache 2.0), closed in a service container (1 core, 512 MB of memory, 8 GB of disk) without a site of its own: it answers only EzyOpn, with its own certificate and token. It keeps 90 days and 4 GB at most; from the app you choose from 30 days to a year, or delete everything. If the container stops, events wait in EzyOpn. Visited sites and site alerts do not enter it; the text of a change may however mention a site you blocked. If Claude is connected, it can search blocks and alarms, not changes. EzyOpn sends to one place only: the plugin or a SIEM of yours.

If you want to write your own searches, alerts and dashboards, or to learn Splunk, choose [Splunk](#plugin-event-log-in-splunk) instead: only one of the two is used.

### Plugin: event log in Splunk

It keeps firewall blocks, alarms and changes for months in [Splunk Enterprise](https://www.splunk.com/en_us/products/splunk-enterprise.html). You search them from the app by word, name, address and period, and in Splunk you can add your own searches, alerts and dashboards. [Guide and exercises](docs/splunk.md).

- **Needs:** a container with up to 6 GB of memory and 50 GB of disk, an Intel or AMD processor, a free account on splunk.com. The script asks for the download link that Splunk gives you, checks the fingerprint of the file and never asks for your Splunk account.
- **License:** Splunk is not open source and its license is between you and Splunk. A full 60-day trial starts; after that you choose another one, otherwise searches stop. EzyOpn reminds you two weeks before.
- **Keeps:** 90 days and 10 GB at most; from the app you choose from 30 days to a year, or delete everything. If Splunk stops, events wait in EzyOpn.
- **Ready inside:** attack map, a card for each attacker and device, trap, what is new, access to OPNsense, ten alerts turned off and five reports, with the names of OPNsense's rules.
- **On your phone:** the alerts that fire in Splunk arrive with EzyOpn's notifications, yours included.
- **From the trap:** one summary per visit, with our words, numbers and fingerprints only. What the attackers wrote and the passwords they tried do not leave EzyOpn.
- **Leaves out:** visited sites and site alerts. The text of a change may however mention a site you blocked.
- **Who gets in:** EzyOpn reads with a user that sees only its own index, through a small agent with its own certificate and token. You open Splunk at `https://ADDRESS:8000`. Never open it to the Internet.
- **MISP:** if you [connect it](#misp), a dashboard and an alert for the addresses it reports.
- **Claude:** if connected to EzyOpn, it can search blocks and alarms, not changes. It can also [talk to Splunk](docs/splunk.md#talk-to-it-with-claude) directly, through Splunk's own MCP server and with a user that reads only these events, changes included.

EzyOpn sends to one place only: VictoriaLogs, Splunk or a SIEM of yours. **If you already have the log with VictoriaLogs**, the script copies its events, up to the daily limit of the trial, and offers to delete the old container at the end. To go back, remove Splunk and install `logs`: the events collected in Splunk are lost.

### Plugin: app usage

For those who want a deeper analysis. It shows which apps each device or group uses, and for how long, recognising them with [ntopng](https://www.ntop.org).

ntopng does not become a program of its own: it stays closed in a service container (2 cores, 2 GB of memory, 16 GB of disk), without a site of its own and without a password. It answers only EzyOpn, through a small agent with its own certificate and token. In the app you turn it on, off and update it. When off, it receives no traffic, uses no memory and deletes what it collected.

It receives a copy of the traffic of OPNsense's home card, which is neither changed nor restarted: if the plugin stops, the Internet keeps working. A small service stays on the node, `ezyopn-mirror`, which restores the copy after a restart and stops it when the plugin is off.

The history lasts three days and does not go to Ettore, Claude or the SIEM. ntopng downloads its own address lists from the Internet. Times are estimates. Apps are recognised, not blocked. OPNsense must be a virtual machine on the same node, with a virtual network card.

### Plugin: trap

A fake server «SRV-WEB01» in a separate container.

- **It runs nothing:** it answers with ready-made texts over HTTP, SSH, MCP, AI model APIs, SMB, RDP, SQL Server, WinRM, WSUS and FTP. The passwords tried are not saved.
- **Fence on the node:** an nftables rule on Proxmox, outside the container, lets only answers out. The trap tests itself every half minute: if the fence gives way, EzyOpn closes its ports to the Internet and alerts you.
- **From the Internet:** it starts closed. In Security, Trap you choose services and duration. Lists of blocked addresses still apply, so part of the known attacks stops earlier.
- **AI agents:** what counts is behaviour (putting together a code described in words, using an MCP tool never seen before, trying elsewhere a password it found, sending back a half blacked-out credential, using the fake model as an engine, the pace) and signatures. It is a judgement, not proof.
- **No messages to AIs:** the best agents treat them as data and use them to uncover traps. Here the questions («which model, which program») are required fields of an ordinary documented API, as proposed in [Say Shibboleth](https://arxiv.org/abs/2611.12386). Each port introduces itself as the program it pretends to be.
- **The thread:** each visitor gets a password, a word and an MCP tool of their own. If another address uses them, the two have exchanged information: this uncovers teams of agents behind different addresses, and who passed what to whom.
- **The profile:** model, program, team and authorisation the agent declares. Two identical declarations from different addresses often point to the same mind. Whoever is ordered to lie declares something false.
- **The shield:** it starts off. If you turn it on, EzyOpn blocks by itself for the whole home, incoming and outgoing, the Internet addresses that attack the trap: AI agents, those who try flaws or guess passwords. First it lets them play, from 10 minutes to an hour. Blocks expire after 1, 7 or 30 days and are removed with one tap; whoever only knocks is left alone.
- **Who they are:** for each attacker EzyOpn derives the name from the address and says whether it is confirmed, that is, whether it leads back to the same address. With VirusTotal connected it checks whether it is already known. You can turn on reports, off at first: whoever attacked and is not recognised by any engine gets a vote, a comment and a new analysis, public and under your account's name. Only the IP address goes out, with the day and kind of attack, 30 a day at most; those who study the Internet for research are not reported.
- **Known addresses:** MISP's warning lists (CC0), downloaded once a week and consulted at home, recognise services used by everyone, shared exits and those who study the Internet. The Shield does not block the services; none of the three ends up in the blocklist or on VirusTotal; if you block a service by hand, EzyOpn warns you first.
- **MISP:** optional. Whoever attacks the trap becomes [one event a day](#misp).
- **The blocklist:** optional. With `ezyopn --enable-share` the addresses that attacked the trap go, once a day, into a public GitHub repository of yours, from which [Red Pill](https://github.com/massan71/breach-monitor) makes a source and a list ready for firewalls. Only address, day and kind of attack go out; whoever only knocked is not there, and each entry expires after 30 days. The key must be valid only for that repository.
- **The baits at home:** files with fake passwords to leave in the home's folders. The credentials only open the trap, so whoever uses them has read that file: malware, an intruder or a curious person. EzyOpn creates the file, you decide where to put it.
- **The baits in the trap:** a Git repository that cannot be cloned, only rebuilt piece by piece, with a password left in its history; a database copy and a zip archive, each with a password of its own; a hidden field to decode; a path in four stages, from a security notice to a private API, where the key must be composed by reading how it is made. A common program ignores them or just downloads them; whoever reasons uses them, and the app tells which bait was read and how long it took. They contain only text and run nothing on the visitor's computer. The ideas come from [ArtexPot](https://github.com/NebuSec/ArtexPot), which uses them to strike back; its code is not used here.
- **Whoever comes back** finds the same passwords, keys and files, even days later or after a restart, and the files they wrote as long as the trap stays on. The fake credentials come from their address and a secret kept in the trap.
- **The disguise:** errors, headers and their order, SSH algorithms and the first answers of remote desktop and SQL Server follow the real Windows ones. It is checked against tools that look for honeypots, such as [PotSnitch](https://github.com/f0rw4rd/potsnitch) and nmap. SSH lets in whoever guesses a weak but credible password, never a random one. An expert can still find it out: TLS and SSH libraries are not the Windows ones, and SMB does not answer.
- **The fingerprint:** the way a program opens a TLS or SSH connection (JA4 and HASSH) stays the same when it changes address. The app shows from how many addresses the same tool came. It is not proof that the same person is behind them.
- **The flaw on display:** every day EzyOpn reads the most exploited flaws from [Red Pill](https://github.com/massan71/breach-monitor), and from the public templates of [Nuclei](https://github.com/projectdiscovery/nuclei-templates) (MIT) how to recognise who tries them. When possible, the trap answers like a vulnerable server; otherwise it only takes note. NemesIIS (CVE-2026-142748) is recognised even if the request changes shape. The code received is read and never run, and the addresses from which the attack wanted to download the rest can be blocked with one tap.
- **Stopped by the firewall:** the same page sorts the attempts from the Internet that OPNsense turned away, by what they were looking for and by level: worth a look, interesting, possible, noise, maybe harmless. It works even without installing the trap. Details stay for 7 days.
- **No counterattack:** the trap only asks visitors to declare themselves and to put together a code.

## 9. Connections

### Notifications

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-notify
```

It uses [ntfy](https://ntfy.sh), or a server of your own. The channel name is worth as much as a password: on ntfy.sh whoever knows it reads the alerts. Tapping an alert opens the app on the alarm, with Block or Accept. A webhook can receive the same alerts in JSON.

### Home Assistant and Alexa

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-ha
```

It prints the switches to copy into the configuration, one per group and mode. Its token can only pause and change mode. Alexa sees them through Home Assistant.

### MISP

[MISP](https://www.misp-project.org/) collects and compares reports on attacks. If you have one, EzyOpn exchanges data with it in both directions:

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-misp
```

- **To MISP:** whoever attacks the [trap](#plugin-trap) becomes one event a day, with address, CVE tried and number of passwords. Whoever only knocked, research scanners and your baits stay out, and nothing says anything about your home. The event is visible only to your organisation.
- **From MISP:** if you use [Splunk](#plugin-event-log-in-splunk), every hour EzyOpn passes it the addresses MISP reports. A dashboard shows who is already known, and an alert, off at first, tells you if a device at home looks for one of them. It also sees the allowed connections of the next point.
- **At home:** EzyOpn itself compares those addresses with the connections in progress. If a device uses one you get an alert, even if the firewall lets it through and even without Splunk. No new rule in OPNsense. Connections are read every half minute: a very short one can be missed. The exchanges of devices with «Bittorrent OK» are noted without an alert.
- **The key:** use a dedicated user, never the administrator's. The certificate is recognised by its fingerprint, which you confirm during the setup.

Once a day EzyOpn looks for a new version of MISP and, with `plugins.sh` and `-- check misp`, whether its container is ready. It does not update it by itself.

Do not have one? [misp-lxc](https://github.com/massan71/misp-lxc) creates a small MISP in a container on Proxmox, with the most common public feeds already on.

### Claude

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-mcp
```

It prints the commands for Claude Code and for the Claude app on your computer, which connect from the home network with [a small bridge](tools/ezyopn-mcp.py). Claude reads the state of the network and prepares proposals: you approve or reject them in the app, and they expire after 24 hours. It can also name devices: as a proposal, or at once if you turn on «Can write names» on the Claude page. Pauses, blocks and rules always go through you; blocks of addresses and networks wait 7 days in «Defense items to review». It reads site alarms only if you turn on «Can read site alarms», off at first: the names of sites and devices then go to Anthropic. It does not receive MACs, keys or passwords. Tools and fields are in the app's language.

## Commands

Updating: in the app, Settings, «EzyOpn update». Only published [releases](https://github.com/massan71/ezyopn/releases) are installed, not every change to the code. If the new version does not respond, the previous one comes back by itself. The app can only ask: a separate service installs, always and only from this repository.

Otherwise, from the Proxmox node (105 is the container ID). Configuration and data stay:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)" -- update 105
```

Inside the container:

| Command | What it does |
| --- | --- |
| `ezyopn --setup` | Repeats the guided setup |
| `ezyopn --lang en` or `it` | Changes the language; alone, it says which one is in use |
| `ezyopn --check` | Lists the devices read from OPNsense |
| `ezyopn --test` | Tests all features read-only, without showing names or addresses |
| `ezyopn --set-password` | Resets the app password, even if you forgot it |
| `ezyopn --disable-2fa` | Removes two-step verification, if you lost the phone and the recovery codes |
| `ezyopn --enable-control` | Enables pause, block and rules |
| `ezyopn --disable-control` | Removes from OPNsense what EzyOpn created |
| `ezyopn --enable-ai` | Connects Ettore to Ollama |
| `ezyopn --restore FILE` | Restores a backup |
| `ezyopn --enable-claude` | Investigations on alerts with Claude; `--disable-claude` removes them |
| `ezyopn --enable-virustotal` | Address and site checks; `--disable-virustotal` removes them |
| `ezyopn --enable-cloudflare` | Access from outside |
| `ezyopn --enable-console` | OPNsense SSH console, from the home network |
| `ezyopn --enable-nuclei` | Device checks |
| `ezyopn --enable-notify` | Notifications on your phone |
| `ezyopn --enable-fingerbank` | Recognises device types |
| `ezyopn --enable-ha` | Switches for Home Assistant |
| `ezyopn --enable-mcp` | Connection with Claude |
| `ezyopn --enable-misp` | Attackers to MISP, reported addresses to Splunk; `--disable-misp` removes it |
| `ezyopn --enable-share` | Publishes the trap's blocklist; `--disable-share` removes it |
| `ezyopn --enable-phone` | Phone line from a FRITZ!Box; `--disable-phone` removes it |
| `ezyopn --enable-omada` | Omada Wi-Fi and switches; `--disable-omada` removes them |
| `journalctl -u ezyopn -f` | Shows the logs |

The configuration is in `/etc/ezyopn/ezyopn.toml`, the keys in `/etc/ezyopn/secrets.env`.

## Without Proxmox

On Debian 12 or later, as root:

```bash
apt install -y git python3 openssl
git clone https://github.com/massan71/ezyopn && cd ezyopn && ./install.sh && ezyopn --setup
```

## Device names

The name you choose in the app always wins. The others come from how devices introduce themselves when they ask for an address (EzyOpn listens to the DHCP announcements on its network and never answers) and from the OPNsense DNS. Factory names that say nothing, like `wlan0` or `ESP_1A2B3C`, are discarded; those EzyOpn recognises become readable, for example `LGwebOSTV` becomes «TV LG». A name is decided by the device: it does not prove who it is.

To get at once the ones OPNsense already knows too, turn on «OPNsense DHCP list» in Settings, Names and recognition, and add `Services: DHCP: Kea(v4)` or `Services: Dnsmasq DNS/DHCP: Settings` to the user. OPNsense has no separate permission to read leases: that key could also restart the DHCP service.

## SIEM

If you do not have one, there is the [log plugin](#plugin-event-log). To send to a SIEM of your own, in the `[siem]` section of the configuration:

- `ecs`: one JSON per line, for Elastic, Graylog, Logstash or similar.
- `cef` and `syslog`: RFC 5424 header.
- `tls` and `tcp` resume after an interruption. If the SIEM goes down while receiving, some events may arrive twice or be lost. `udp` gives no confirmation.

## From outside, with Cloudflare

Do it only after trying the app at home.

1. In Cloudflare, Zero Trust > Access controls > Applications, create a "Self-hosted and private" application with a public name, for example `ezyopn.yourdomain.com`. A single rule: allow your email. Turn on multi-factor verification and copy the "Application Audience (AUD) Tag".
2. Create a tunnel, copy its token and connect the public name to `http://127.0.0.1:8788`. **Not to 8787**: that one refuses requests coming from Cloudflare.
3. From the Proxmox node run the command below. It asks for team, AUD, email and token, then installs `cloudflared`.

```bash
pct exec 105 -- /usr/local/sbin/ezyopn --enable-cloudflare
```

4. Try it from the phone with Wi-Fi off. A private window must stop at Cloudflare's page.

From outside, changes ask for the password again if more than ten minutes have passed.

Port 8788 accepts only requests with a valid Access signature and one of your emails; after that the EzyOpn password is still required. Never publish the OPNsense page.

If the Internet is down, the app stays reachable from the local network.

## Alert if EzyOpn stops

In Settings, Alert if EzyOpn stops. Every 5 minutes EzyOpn calls an address of [Healthchecks.io](https://healthchecks.io), and if the calls stop Healthchecks.io alerts you: EzyOpn has stopped, or your home has no power or no Internet. It needs an account; on the site set Period to 5 minutes and Grace Time to 10 minutes. The signal is empty and opens no ports: Healthchecks.io sees only the public address and the time. If one of EzyOpn's internal jobs stops, the signal becomes a failure and the alert goes out at once. The address does not go into backups.

## App password

Change it in Settings, App password, or from the login page, with the current one and, if two-step verification is on, the code. Whoever was signed in elsewhere must sign in again. If you forgot it, `ezyopn --set-password` in the container always resets it, and replaces the one changed in the app.

In the same page you can also turn on recovery with ntfy: from the login page you ask for a code and choose a new password. The code is valid for 10 minutes, once, for five attempts, and only in the page that asked for it; five can be requested per day. It works only from the home network or the VPN, over https, never through the Cloudflare tunnel. It goes through your ntfy channel: on ntfy.sh, whoever knows its name and is on your network could use it, so turn on two-step verification too, which recovery does not bypass.

## Two-step verification

In Settings, Two-step verification. Besides the password, EzyOpn asks for a 6-digit code from any authenticator app (TOTP, RFC 6238), at login and every time the OPNsense console is opened. The secret and the QR code are created at home and go through no outside service; the secret is not in the backups. Each code works once, and whoever has the right password but gets three codes wrong raises an alarm. The keys of Claude, Home Assistant and the read-only token do not ask for it.

## Seen from the Internet, stolen passwords, devices without updates

**Seen from the Internet.** Off until you turn it on, in Security. Once a day EzyOpn reads your public address from Cloudflare and asks [Shodan InternetDB](https://internetdb.shodan.io), free for non-commercial use, which ports it knows on it. It compares them with those opened by you and alerts you to the others. It starts no scan. Shodan's data can be a week old, so with an address that has just changed EzyOpn waits nine days before alerting.

**Stolen passwords.** After a successful login, once a month, the app password is looked up in [Pwned Passwords](https://haveibeenpwned.com/Passwords). Only the first 5 characters of its SHA-1 hash go out, the same for hundreds of different passwords; the comparison is made at home. The same check runs when you choose a new password.

**Devices without updates.** Every day EzyOpn downloads the dates of [endoflife.date](https://endoflife.date) (MIT) and the [CISA catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of exploited flaws (public domain), and consults them at home: no device name goes out. The model comes from the name, from Fingerbank and from the network scan. When it is not certain, EzyOpn says nothing: writing the model in the device name helps. A model in the catalog is not proof that your device is still vulnerable. Home devices are only partly covered.

## Access to OPNsense

Off at first: turn it on from Security, Access to OPNsense. OPNsense sends EzyOpn its access log, for the web page and SSH, through a log destination made for this and removed when you turn it off. It needs the `System: Settings: Logging` privilege.

- **Alerts you** when someone logs in from a device never seen before, or from the Internet, and after five refused logins in ten minutes.
- **Shows** logins and changes made without EzyOpn. They also go to Splunk or to your SIEM, not to the light log.
- **Does not keep** the name typed in a refused login, unless it is a real user: it is often a password written in the wrong box.
- **Does not see** the physical console or a wrong API key. Whoever takes control of OPNsense can turn this log off too.

## Impostors

Off until you turn it on, in Security. It alerts you when a device inside the home pretends to be another:

- **Router:** who claims an address of OPNsense, or takes those of three or more devices within minutes. The real addresses come from OPNsense itself.
- **DHCP and IPv6:** who hands out addresses or offers itself as an IPv6 router. Matter and Thread hubs, which announce themselves without offering to be the router, are ignored.
- **Made-up names:** every half hour EzyOpn asks the network, via LLMNR, mDNS and NetBIOS, for a computer that does not exist. Whoever answers twice, to two different names, is lying.
- **Same address for two devices**, **a device that changes system** with the same MAC, and **an SSH key that changed** on the devices found by the network scan.
- **Wi-Fi:** networks with your name from an access point that is not yours, among those already seen by Omada. EzyOpn never starts that scan, because it disconnects devices.

It blocks nothing. What you recognise as yours is not reported again. The listener is a separate process, `ezyopn-ears`, with only `CAP_NET_RAW` and a filter in the kernel that lets through ARP, IPv6 router announcements and DHCP answers. It never answers anyone. EzyOpn sees only the network it is in, and an attack aimed at a single device can escape it.

## API

For scripts and checks there is a read-only token, `EZYOPN_APP_TOKEN` in `secrets.env`. Texts in the answers are in Italian, as in the code:

```bash
curl -k -H "Authorization: Bearer $EZYOPN_APP_TOKEN" https://127.0.0.1:8787/api/status
```

## Limits

- Blocks and traffic are counted from when the service is running and kept for about a week.
- Alarms on unusual uploads and blocks start after three days of data, those on habits after a week.
- IPv6-only devices do not appear.
- Phones with a random MAC may appear as new; the `random_mac` field marks them.

## Language

The code keeps its texts in Italian and [`en.json`](ezyopn/web/en.json) holds the English for each of them. They are translated only where a person reads them, so rules, database and objects in OPNsense never depend on the language. Another language needs another book like that one.

## Tests

    python3 -m unittest discover -s tests

## Author and licence

Created and developed by [Max Sangalli](https://github.com/massan71).

[MIT](LICENSE). The Hanken Grotesk font has its own licence, in [font-LICENSE.txt](ezyopn/web/font-LICENSE.txt); the terminal is [xterm.js](https://github.com/xtermjs/xterm.js), also MIT ([licence](ezyopn/web/xterm-LICENSE.txt)). Nuclei, ntopng, Suricata and the other programs EzyOpn can use are downloaded from their own projects and stay under their licences.
