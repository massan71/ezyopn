# Splunk with EzyOpn

[Italiano](splunk.it.md)

EzyOpn puts firewall blocks, alarms and changes into Splunk. In the app you find them under «Log»; in Splunk you can write your own searches, alerts and dashboards on them. It is also a good way to learn it: the data is the real data of your home.

## Getting started

Open `https://ADDRESS:8000`, with the address printed at the end of the installation. The user is `admin`, the password is the one you chose. The browser warns about the certificate, because it is home-made.

The «EzyOpn» app has seven dashboards: home network, attack map, card of an attacker, card of a device, trap, what is new, access to OPNsense. Touching an address or a device opens its card. Under each panel, the magnifying glass opens the search that draws it: reading them is the first exercise.

- **Index:** `ezyopn`. Every search starts with `index=ezyopn`.
- **Kind of event:** `kind`, which is `blocks`, `passes`, `alarms`, `changes`, `trap` or `console`.
- **Useful fields:** `src`, `src_host` (the name of the device), `src_zone` (`home` or `internet`), `dest`, `dest_port`, `transport`, `action`, `rule_name`, `message`.

These are the names of the CIM, Splunk's standard: you will meet them at work. The original ones, such as `source.ip`, still work; if they have a dot, inside `eval` and `where` they go in single quotes.

**Alerts and reports.** Under Alerts there are ten ready ones, turned off: address reported by MISP, port on the rise, regular contacts, OPNsense changed by hand, port scan, scan shared among neighbours, device out of its average, sudden peak, AI agent or someone from home in the trap, no events. Turn on those you want with Edit, Enable; when they fire you find them in Activity, Triggered Alerts. Under Reports there are five searches already written.

**Regular but harmless contacts.** The «Regular contacts» alert finds whoever keeps trying the same address, as malware does and many normal programs too. Leave out those you recognise in Settings, Advanced search, Search macros, `ezyopn_expected`: for example `(src_host="Home Assistant" dest_port=8443)`. Leave out as little as possible.

**On your phone.** Alerts arrive within a minute or two with EzyOpn's notifications, if you turned them on. The trap one does not, because EzyOpn already alerts you by itself. For your own alerts: Add Actions, «Phone (EzyOpn)»; the message can contain fields, such as `$result.src$`. Twelve an hour at most. If EzyOpn itself is off, it cannot alert you. To try it, search:

```
| makeresults | eval test="it works" | table test | sendalert ezyopn
```

**The trap.** One event per visit arrives, a few minutes after it ends: who it was, services touched, flaws tried, baits opened, fingerprints. What the attackers wrote and the passwords they tried do not arrive.

## The license

The terms are Splunk's and may change: this is only a summary.

| License | How long | What changes |
|---|---|---|
| Trial | 60 days, starts by itself | Everything on |
| Personal Dev/Test | 6 months, renewable | Everything on, up to 50 GB a day. Only for people who work at a Splunk customer |
| Developer | See its terms | Everything on, 10 GB a day. For developing and testing content for Splunk |
| Free | No expiry | 500 MB a day, no password and no alerts |

When the trial ends, searches stop until you choose another license, in Settings, Licensing. EzyOpn reminds you two weeks before, on the Status page. With Free, anyone at home opens Splunk as administrator. [License types](https://help.splunk.com/en/data-management/splunk-enterprise-admin-manual/10.4/configure-splunk-licenses/types-of-splunk-enterprise-licenses), [personal Dev/Test](https://www.splunk.com/en_us/resources/personalized-dev-test-licenses.html).

## Ten exercises

Try them before opening the solution. Choose «Last 24 hours», unless stated otherwise.

**1. How many events of each kind?**

<details><summary>Solution</summary>

```
index=ezyopn | stats count by kind
```
</details>

**2. Which devices were blocked the most?**

<details><summary>Solution</summary>

```
index=ezyopn kind=blocks src_host=* | top limit=10 src_host
```
</details>

**3. Which ports do they try from the Internet?** You need to leave out the home addresses.

<details><summary>Solution</summary>

```
index=ezyopn kind=blocks src_zone=internet
| top limit=15 dest_port
```
</details>

**4. Who tries many different ports?** It is the sign of a scan.

<details><summary>Solution</summary>

```
index=ezyopn kind=blocks
| stats dc(dest_port) as ports, count by src
| where ports > 10
| sort - ports
```
</details>

**5. The trend hour by hour, one colour per kind.**

<details><summary>Solution</summary>

```
index=ezyopn | timechart span=1h count by kind
```
</details>

**6. The same, but instantly.** `tstats` reads only the index. Compare the times with «Job», «Inspect job».

<details><summary>Solution</summary>

```
| tstats count where index=ezyopn by _time span=1h kind
| timechart span=1h sum(count) by kind
```
</details>

**7. Which countries do they come from?**

<details><summary>Solution</summary>

```
index=ezyopn kind=blocks
| iplocation src
| where isnotnull(Country) AND Country != ""
| top limit=15 Country
```
</details>

**8. Who comes back every day?** Use «Last 7 days».

<details><summary>Solution</summary>

```
index=ezyopn kind=blocks
| bin _time span=1d as day
| stats dc(day) as days, count by src
| where days >= 5
| sort - days, - count
```
</details>

**9. Is a device doing something unusual?** Compare each hour with its average. Use «Last 7 days».

<details><summary>Solution</summary>

```
index=ezyopn kind=blocks src_host=*
| bin _time span=1h
| stats count by _time src_host
| eventstats avg(count) as mean, stdev(count) as spread by src_host
| where count > mean + 3 * spread AND count > 20
| sort - count
```
</details>

**10. Turn exercise 9 into an alert.** «Save As», «Alert», every hour, when the number of results is greater than zero. The Free license has no alerts.

## Studying for the certification

Splunk has [free courses](https://www.splunk.com/en_us/training/free-courses/overview.html) you can follow at your own pace. The first exam is Splunk Core Certified User, then Core Certified Power User. Exercises 1 to 6 concern the first, the others lead towards the second.

## Talk to it with Claude

Splunk has an MCP server of its own, an app you install: Claude writes the searches and reads the results.

1. In Splunk: Apps, Find More Apps, look for **Splunk MCP Server** and install it with your splunk.com account.
2. In the shell of Proxmox: `bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- claude splunk`. It creates the user `claude`, which only reads the `ezyopn` index, and restarts Splunk.
3. Follow the two steps it prints: a token created in the app, and a command for the computer with Claude.

What Claude reads goes to Anthropic: addresses, device names, firewall blocks, alarms and changes. Visited sites are not in Splunk. The token is like a password. The [bridge](../tools/splunk-mcp.py) recognises Splunk's certificate by its fingerprint, without turning the check off.

## Careful

- **Never open it to the Internet.** It holds addresses, device names and habits of your home. From outside, go through the VPN.
- **Daily limit.** If you add other data, check in Settings, Licensing that you stay below the limit.
- **What not to touch.** The «EzyOpn» app is rewritten at every update: to change the dashboard, clone it. Do not delete the `ezyopn` user, which the app uses to read.
