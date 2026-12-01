# Wazuh MISP IoC lookup integration

Checks the **IP addresses, domains, URLs and file hashes** in your Wazuh alerts against the indicators of compromise (IoCs) in your MISP instance. If MISP knows a value, Wazuh raises a level 12 alert with the MISP event title and a direct link to the event. Optionally, a sighting is pushed back to MISP.

It works with any alert that contains such values, for example:

- successful SSH, RDP, VPN or Office 365 logins from an IP listed in MISP
- Suricata IDS alerts involving a known C2 server
- Sysmon events with a known malicious domain, destination IP or process hash
- new files (FIM) with a known malware hash

| File | Purpose |
|------|---------|
| [`scripts/custom-misp_ioc.py`](scripts/custom-misp_ioc.py) | The integration script, runs on the Wazuh manager |
| [`rules/misp_ioc_rules.xml`](rules/misp_ioc_rules.xml) | Wazuh rules that turn the MISP results into alerts |
| [`EXAMPLES.md`](EXAMPLES.md) | Use cases, walkthroughs, Docker, tag filtering, tuning, operational notes |
| [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) | Logs, manual test run, common problems, internal CA certificates |

Tested with Wazuh 4.14.x and the Python 3.10 that ships with the Wazuh manager.

## How it works

`wazuh-integratord` passes every alert matching the `<integration>` filter to the script. The script extracts public IPs, domains, URLs and hashes from the alert, looks them up in MISP in one request (IDS-flagged attributes only, warninglists applied), and sends one result per match back to Wazuh. Integrations only see **alerts** (level ≥ 3), not every raw event, see [Integration or CDB list?](EXAMPLES.md#integration-or-cdb-list).

## Requirements

- Wazuh manager 4.x with root shell access. In a cluster: **every manager node**.
- MISP reachable from all manager nodes via HTTPS, with a certificate the manager trusts.
- A dedicated MISP user with an auth key.
- MISP events with IDS-flagged `ip-src`, `ip-dst`, `domain`, `hostname`, `url`, `md5`, `sha1`, `sha256` (or composite) attributes.

Python and `requests` ship with the Wazuh manager. Nothing has to be installed with `pip`.

## Setup

### 1. Create a MISP user and auth key

1. **Administration → Add User**: a technical user (not a personal account), role **User**. **Read Only** is enough if you don't push sightings.
2. **Administration → List Auth Keys → Add authentication key** for that user. Restrict *Allowed IPs* to your Wazuh managers. Copy the key, MISP shows it only once.
3. Check the key from every manager node. A JSON document starting with `{"response"` means it works, a `403` means the key or the allowed IPs are wrong:

```bash
curl -s -X POST "https://misp.your-company.example/attributes/restSearch" \
  -H "Authorization: YOUR_MISP_AUTH_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"to_ids": 1, "limit": 1, "returnFormat": "json"}'
```

Feeds must be **fetched into events** (*Sync Actions → Feeds → Fetch and store all feed data*). Feeds that are only cached are not searched by `restSearch`. Also enable the MISP **warninglists** (public DNS resolvers, CDNs, cloud providers, top domains). They remove most false positives on IPs and domains.

### 2. Install the script

On **every** manager node:

```bash
cp scripts/custom-misp_ioc.py /var/ossec/integrations/custom-misp_ioc.py
chown root:wazuh /var/ossec/integrations/custom-misp_ioc.py
chmod 750        /var/ossec/integrations/custom-misp_ioc.py
```

The file name **must start with `custom-`**, otherwise Wazuh doesn't run it. Keep the first line (`#!/var/ossec/framework/python/bin/python3`), it makes the script use the Python that ships with Wazuh. For Docker, see [Running in Docker](EXAMPLES.md#running-in-docker).

### 3. Configure the integration

Add inside `<ossec_config>` of `/var/ossec/etc/ossec.conf` on **every** manager node:

```xml
<integration>
  <name>custom-misp_ioc.py</name>
  <hook_url>https://misp.your-company.example</hook_url>
  <api_key>YOUR_MISP_AUTH_KEY</api_key>
  <group>authentication_success,ids,syscheck</group>
  <alert_format>json</alert_format>
  <options>{
      "ignore_domains": ["your-company.example"],
      "push_sightings": true
  }</options>
</integration>
```

`<group>` selects which alerts are checked (an alert in **any** of the groups). You can add `<rule_id>` and `<level>` filters; combined filters must **all** match. See [Which alerts to check](EXAMPLES.md#which-alerts-to-check) for more filters per use case.

| Option | Default | Meaning |
|--------|---------|---------|
| `fields` | `DEFAULT_FIELDS` in the script | Alert fields (dot notation) searched for IoCs. Replaces the default list, which covers common decoders, Sysmon, Suricata, Office 365 and FIM. |
| `ignore_domains` | `[]` | Domains (and their subdomains) never sent to MISP. **Put your own and your internal domains here.** `.local`, `.lan`, `.internal`, `.corp`, `.home`, `.intranet`, `.localdomain` and `.arpa` are always ignored. |
| `tags` | *(none)* | Only match attributes whose attribute or event carries **at least one** of these tags. See [Filtering by MISP tags](EXAMPLES.md#filtering-by-misp-tags). |
| `exclude_tags` | *(none)* | Never match attributes whose attribute or event carries **any** of these tags. |
| `enforce_warninglist` | `true` | Let MISP drop values that are on an enabled warninglist. |
| `max_matches` | `50` | Maximum number of MISP attributes evaluated per alert. |
| `timeout` | `10` | Seconds to wait for MISP per request. |
| `retries` | `3` | How often a **timed-out** request is retried. |
| `report_rate_limit` | `true` | Raise rule 100823 when MISP answers *429 Too Many Requests*. |
| `push_sightings` | `false` | Add a sighting in MISP for each matched value. |
| `sightings_source` | `wazuh` | The "source" shown for the sighting in MISP. |
| `debug` | `false` | Write extracted IoCs, MISP requests and results to `/var/ossec/logs/integrations.log`. |

### 4. Install the rules and restart

```bash
cp rules/misp_ioc_rules.xml /var/ossec/etc/rules/misp_ioc_rules.xml
chown wazuh:wazuh /var/ossec/etc/rules/misp_ioc_rules.xml
chmod 660         /var/ossec/etc/rules/misp_ioc_rules.xml

/var/ossec/bin/wazuh-analysisd -t      # no output and exit code 0 = configuration and rules OK
systemctl restart wazuh-manager
grep -iE 'integratord|duplicated' /var/ossec/logs/ossec.log | tail -5
```

Expected: `wazuh-integratord: INFO: Enabling integration for: 'custom-misp_ioc.py'.` In a cluster, the rules file only goes on the **master**, it is synchronised to the workers.

| Rule | Level | Fires when |
|------|-------|------------|
| `100820` | 0 | Base rule, any result of the integration |
| `100821` | **12** | **A value of the alert matched a MISP IoC** (one alert per value and MISP event) |
| `100822` | 10 | MISP returned 403: wrong auth key, missing permissions or IP not allowed |
| `100823` | 10 | MISP returned 429: rate limit reached |
| `100824` | 10 | Any other error: timeout after all retries (408), connection or TLS error, HTTP 5xx |

> [!WARNING]
> If other rules already use IDs 100820–100824, Wazuh ignores the duplicates and the integration silently stops alerting. Check with `grep -rlE 'id="1008(2[0-4])"' /var/ossec/etc/rules/` and renumber (including the `if_sid` references) if needed.

### 5. Test

Paste into `/var/ossec/bin/wazuh-logtest`:

```json
{"integration": "misp_ioc", "misp_ioc": {"value": "185.220.101.1", "type": "ip-src", "event_uuid": "e", "event_info": "Test event"}}
```

Expected: `id: '100821'`, `level: '12'`. To test the script against MISP, see [Manual test run](TROUBLESHOOTING.md#manual-test-run). For end-to-end walkthroughs (EICAR file via FIM, SSH login), see [EXAMPLES.md](EXAMPLES.md).

## Migrating from `custom-misp_file_hashes.py`

This integration replaces the earlier FIM-only `custom-misp_file_hashes.py`. Change `<name>` in `ossec.conf` to `custom-misp_ioc.py` and swap the rules file. The match rule is now `100821` (was `100802`) and fields are under `data.misp_ioc.*`. See [Migration details](EXAMPLES.md#migrating-from-custom-misp_file_hashespy).

## References

* https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html
* https://wazuh.com/blog/how-to-integrate-external-software-using-integrator/
