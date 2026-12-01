# MISP IoC integration: examples and in-depth topics

This page complements the [README](README.md), which covers installation and configuration.

## Contents

- [Integration or CDB list?](#integration-or-cdb-list)
- [Which alerts to check](#which-alerts-to-check)
- [Walkthrough: malware hashes from FIM](#walkthrough-malware-hashes-from-fim)
- [Walkthrough: SSH login from a known-bad IP](#walkthrough-ssh-login-from-a-known-bad-ip)
- [Filtering by MISP tags](#filtering-by-misp-tags)
- [Working with the alerts](#working-with-the-alerts)
- [Tuning](#tuning)
- [Operational notes](#operational-notes)
- [Running in Docker](#running-in-docker)
- [Migrating from `custom-misp_file_hashes.py`](#migrating-from-custom-misp_file_hashespy)

---

## Integration or CDB list?

Wazuh offers two ways to use threat intelligence. They complement each other.

| | **This integration** (live lookup) | **CDB lists** (local lookup) |
|---|---|---|
| How | Script queries MISP for each alert | MISP IoCs are exported to a Wazuh CDB list; rules check fields against the list |
| Works on | Alerts (level ≥ 3) | Every event, including level 0 |
| Volume | Hundreds to a few thousand alerts per hour | Unlimited, the lookup is a local hash table |
| Freshness | Always current | As current as the last export (e.g. hourly) |
| Context in the alert | MISP event title, attribute type, tags, permalink | Only "value is on the list" |
| Sightings back to MISP | Yes | No |
| Needs MISP to be reachable | Yes | Only for the export job |

Use **this integration** for events that are already alerts and are relatively rare but high-value: successful logins, IDS alerts, Sysmon alerts, FIM changes, firewall denies you already alert on.

Use **CDB lists** for raw, high-volume telemetry: every DNS query, every firewall connection, every proxy request. The Wazuh default ruleset ships an example in `/var/ossec/ruleset/rules/0999-malicious-ioc-rules.xml` (lists under `etc/lists/malicious-ioc/`). MISP can export IoCs in a suitable format via `/attributes/restSearch` with `"returnFormat": "text"` or `"csv"`.

---

## Which alerts to check

| Use case | Filter | Fields used |
|----------|--------|-------------|
| Successful logins (SSH, Windows logon, VPN, …) from a known malicious IP | `<group>authentication_success</group>` | `data.srcip` |
| Office 365 / Entra ID activity from a known malicious IP | `<group>office365</group>` plus `<level>3</level>` or specific `rule_id`s | `data.office365.ClientIP` |
| Suricata alerts with known C2 servers / domains | `<group>ids</group>` | `data.src_ip`, `data.dest_ip`, `data.dns.rrname`, `data.http.hostname`, `data.tls.sni` |
| Sysmon process creation with a known malware hash | `<group>sysmon_event1</group>` | `data.win.eventdata.hashes` |
| Sysmon network / DNS events | `<group>sysmon_event3,sysmon_event_22</group>` | `data.win.eventdata.destinationIp`, `.destinationHostname`, `.queryName` |
| New or changed files with a known malware hash | `<group>syscheck</group>` and `<rule_id>550,554</rule_id>` (in a separate `<integration>` block) | `syscheck.*_after` |
| Firewall or web server alerts | e.g. `<group>firewall,web</group>` with `<level>6</level>` | `data.srcip`, `data.dstip`, `data.url` |

You can define **several `<integration>` blocks** with the same script and different filters, e.g. one for logins and one for FIM with a `rule_id` filter.

For Sysmon, only events that already raise an alert in your ruleset are checked. With the default ruleset these are suspicious process creations and network connections (e.g. rules in `0800-sysmon_id_1.xml` and `0810-sysmon_id_3.xml`), not every process or every connection.

To check a field from your own decoders, copy `DEFAULT_FIELDS` from [the script](scripts/custom-misp_ioc.py) into the `fields` option and add your field, e.g. `"data.client_ip"`. Use the field names as they appear in the alert JSON. Fields that don't exist in an alert are skipped.

---

## Walkthrough: malware hashes from FIM

### Monitor a directory

On the agent, enable file integrity monitoring for the directory you are interested in (`/var/ossec/etc/ossec.conf` on Linux):

```xml
<ossec_config>
  <syscheck>
    <disabled>no</disabled>
    <directories check_all="yes" realtime="yes">MONITORED_DIRECTORY_PATH</directories>
  </syscheck>
</ossec_config>
```

`check_all` includes the MD5, SHA1 and SHA256 hashes. Restart the agent (`systemctl restart wazuh-agent`). When a new file is added to the directory, Wazuh raises rule `554` with the file's metadata and hashes:

![Wazuh Threat Hunting showing file creation events](images/wazuh_file_creation_alert_id_554.png)

![Wazuh file creation alert details](images/wazuh_syscheck_file_creation_alert_details.png)

### Check new files against MISP

On the manager, add a separate `<integration>` block for FIM alerts:

```xml
<integration>
  <name>custom-misp_ioc.py</name>
  <hook_url>https://misp.your-company.example</hook_url>
  <api_key>YOUR_MISP_AUTH_KEY</api_key>
  <group>syscheck</group>
  <rule_id>550,554</rule_id>
  <alert_format>json</alert_format>
  <options>{"push_sightings": true}</options>
</integration>
```

### Test with EICAR

Add the `eicar.com` hashes as IDS-flagged attributes to a MISP event that is visible to the integration's MISP user:

* **MD5:** `44d88612fea8a8f36de82e1278abb02f`
* **SHA1:** `3395856ce81f2b7382dee72602f798b642f14140`
* **SHA256:** `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`

On the agent, download the EICAR test file into the monitored directory:

```bash
curl -Lo MONITORED_DIRECTORY_PATH/malicious-file.exe https://secure.eicar.org/eicar.com
```

In *Threat intelligence → Threat Hunting → Events* you should see rule `554` followed by rule `100821`. `data.misp_ioc.source.file` contains the path of the file. Each hash that is in MISP raises its own `100821` alert.

You can then use Wazuh *Active Response* to act on rule `100821`, e.g. to delete the file. See the [Wazuh documentation](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html) and [this tutorial](https://wazuh.com/blog/detecting-and-responding-to-malicious-files-using-cdb-lists-and-active-response/).

---

## Walkthrough: SSH login from a known-bad IP

1. Create a MISP event for testing:
   - Distribution: **Your organisation only**
   - Info: `Wazuh integration test - safe to delete`
   - Tags: one of your `tags` if you use that option, and none of your `exclude_tags`
   - Attribute: type `ip-src`, value = a **public** IP address you control, e.g. the public egress IP of your office or a test VM. **"For Intrusion Detection System" checked.**

   Private and documentation addresses (`10.x`, `192.168.x`, `192.0.2.x`, `198.51.100.x`, `203.0.113.x`, …) are never sent to MISP and can't be used for testing.
2. Make sure `authentication_success` is in the `<group>` filter of the integration.
3. Log in via SSH to a Linux server with a Wazuh agent **from the test IP**. Within seconds you should see:
   1. rule `5715` "sshd: authentication success." with `srcip` = your test IP
   2. rule `100821` "MISP: ip-src &lt;IP&gt; matched MISP event "Wazuh integration test - safe to delete""
   3. a sighting on the attribute in MISP (if `push_sightings` is enabled)

Delete the test event in MISP afterwards. Otherwise every login from your office raises a level 12 alert.

---

## Filtering by MISP tags

MISP events and attributes are usually tagged with their sharing level (`tlp:clear`, `tlp:amber`, …), their source, a confidence or false-positive rating, or MITRE ATT&CK and threat actor galaxies. You can use these tags in two places.

**1. In MISP, before a match happens (`tags` / `exclude_tags`).** The script passes both lists to MISP, so non-matching attributes never leave MISP. Both lists check the tags of the attribute **and** the tags of its event.

| Configuration | Matches attributes that … |
|---------------|---------------------------|
| *(neither option)* | … are IDS-flagged, regardless of tags |
| `"tags": ["tlp:clear", "tlp:green"]` | … carry `tlp:clear` **or** `tlp:green` |
| `"exclude_tags": ["wazuh:ignore"]` | … do **not** carry `wazuh:ignore` |
| both | … carry one of `tags` **and** none of `exclude_tags` |

Tag names must be written exactly as they appear in MISP. Tags from taxonomies contain quotes, which must be escaped in the JSON options, e.g. `"exclude_tags": ["false-positive:risk=\"high\""]`.

A good pattern is a **local suppression tag**. Create a tag such as `wazuh:ignore` in MISP (mark it as *local only* so it is never shared) and add it to `exclude_tags`. Analysts can then silence a noisy IoC by tagging the attribute or event in MISP. No Wazuh change or restart is needed.

> [!IMPORTANT]
> Before you use `tags`, check how the events in your MISP are actually tagged. Many feeds produce events without TLP tags. With `"tags": ["tlp:clear"]` their IoCs will then **never** match. `exclude_tags` is safer: it only removes what is explicitly tagged.

**2. In Wazuh, after a match (`misp_ioc.tags`).** Every match carries all tags of the attribute and its event in `data.misp_ioc.tags`. Wazuh rules can then raise, lower or suppress alerts per tag, see [Different levels per MISP tag](#different-levels-per-misp-tag).

---

## Working with the alerts

The fields of a match are under `data.misp_ioc.*`:

| Field | Content |
|-------|---------|
| `data.misp_ioc.value` | The value that matched (IP, domain, URL or hash) |
| `data.misp_ioc.field` | The alert field it came from, e.g. `data.srcip` |
| `data.misp_ioc.type` / `.category` | Type and category of the MISP attribute, e.g. `ip-dst` / `Network activity` |
| `data.misp_ioc.event_info` | Title of the MISP event |
| `data.misp_ioc.tags` | All tags of the MISP attribute and its event, e.g. `tlp:clear`, `misp-galaxy:threat-actor="APT28"` |
| `data.misp_ioc.event_id` / `.event_uuid` / `.attribute_uuid` | MISP IDs |
| `data.misp_ioc.permalink` | Direct link to the attribute in the MISP event |
| `data.misp_ioc.source.alert_id` | ID of the original Wazuh alert, for correlation |
| `data.misp_ioc.source.file` | File path, for FIM alerts |
| `data.misp_ioc.source.rule_id` / `.rule_level` / `.rule_description` | The rule of the original alert |
| `data.misp_ioc.error` / `.description` | Error code and text, if the MISP query failed |
| `agent.name` / `agent.id` | The agent of the original alert |

Useful queries:

```text
rule.id:100821                                         # all matches
rule.id:100821 and data.misp_ioc.source.rule_id:5715   # SSH logins from known bad IPs
rule.groups:misp and rule.level>=10                    # matches and integration errors
rule.id:100821 and data.misp_ioc.tags:"tlp:clear"      # matches on TLP:CLEAR intel
```

To see the original event for a match, search for `id:<data.misp_ioc.source.alert_id>`.

Example alert (shortened):

```json
{
  "rule": {"id": "100821", "level": 12, "groups": ["misp", "threat_intel"],
           "description": "MISP: ip-src 185.220.101.1 matched MISP event \"Tor exit nodes\""},
  "agent": {"id": "001", "name": "web01"},
  "data": {
    "integration": "misp_ioc",
    "misp_ioc": {
      "value": "185.220.101.1",
      "field": "data.srcip",
      "type": "ip-src",
      "category": "Network activity",
      "event_info": "Tor exit nodes",
      "tags": ["tlp:clear", "type:OSINT"],
      "permalink": "https://misp.your-company.example/events/view/5f0c.../searchFor:9a1b...",
      "source": {"alert_id": "1761121000.12345", "rule_id": "5715", "rule_level": "3",
                 "rule_description": "sshd: authentication success."}
    }
  }
}
```

**Recommended response:** open the permalink and assess the MISP event (age, threat level, source, tags). A successful login or an outbound connection to a current C2 server is an incident. An old Tor exit node in an SSH brute force alert is usually not.

---

## Tuning

### Different levels per IoC type

IP addresses change owners and are often shared (cloud, hosting, VPN, Tor), so IP matches are less reliable than hash matches. Add child rules to `misp_ioc_rules.xml` to set the level per type, e.g.:

```xml
<rule id="100825" level="8">
    <if_sid>100821</if_sid>
    <field name="misp_ioc.type">^ip-</field>
    <description>MISP: IP $(misp_ioc.value) matched MISP event "$(misp_ioc.event_info)"</description>
</rule>
```

Similar exceptions are possible on `misp_ioc.value` (a single false-positive IoC), `misp_ioc.source.rule_id` (a noisy source) or `misp_ioc.event_info` (a noisy feed). Set their level to `0` to suppress them.

### Different levels per MISP tag

`misp_ioc.tags` contains all tags of the match. A rule matches if the given text appears in any of them. For example, raise matches attributed to a known threat actor to level 14:

```xml
<rule id="100826" level="14">
    <if_sid>100821</if_sid>
    <field name="misp_ioc.tags">misp-galaxy:threat-actor=</field>
    <description>MISP: $(misp_ioc.type) $(misp_ioc.value) belongs to a known threat actor (MISP event "$(misp_ioc.event_info)")</description>
</rule>
```

Other useful tags are `tlp:red` / `tlp:amber` (handle the alert with care when forwarding), `confidence-level:`, `kill-chain:` or the tags of a specific feed. To suppress matches by tag, prefer `exclude_tags` (see [Filtering by MISP tags](#filtering-by-misp-tags)). It saves the alert entirely and works without touching Wazuh.

If several child rules of `100821` match the same alert, Wazuh uses the one with the **highest level**, regardless of the order in the file. An IP match of a threat actor therefore raises 100826 (level 14), not 100825 (level 8). A level 0 suppression rule loses against any other matching child rule; use `exclude_tags` for that instead.

### Checking every DNS query or connection

The default Sysmon rules for DNS queries (61650) and network connections (61605) have level 0, so the integration never sees them. You can raise them with a custom rule:

```xml
<group name="windows,sysmon,">
    <rule id="100830" level="3">
        <if_sid>61650</if_sid>
        <description>Sysmon - Event 22: DNS query for $(win.eventdata.queryName)</description>
        <options>no_full_log</options>
    </rule>
</group>
```

and add `<rule_id>100830</rule_id>` to an `<integration>` block. **Think twice before doing this.**

- Every DNS query of every Windows host becomes an alert in the indexer and starts a Python process plus a MISP request on the manager. A single workstation makes thousands of DNS queries per day.
- DNS queries show which websites your employees visit. Sending them to MISP may need approval from your data protection officer or works council, especially if MISP is operated by a third party.

For complete coverage of DNS and network telemetry, prefer a CDB list (see [Integration or CDB list?](#integration-or-cdb-list)). If you raise the rule anyway, restrict it, e.g. to servers or to a test group first. This rule is a template and has not been tested against live Sysmon data, so check it with a Windows agent before rollout.

---

## Operational notes

- **Volume.** Each matching alert starts one Python process and one MISP request (plus one sighting request on a hit). Check how many alerts your filter selects before enabling it, e.g. in the dashboard with `rule.groups:authentication_success` over the last 24 hours. A few thousand per hour are fine for a typical MISP. For more, narrow the filter or use CDB lists. While MISP rejects requests with 429, the alerts in that period are **not checked**. Only disable rule 100823 with `"report_rate_limit": false` if someone else watches MISP's rate limit.
- **Data protection.** The script sends public IP addresses, domains, URLs and hashes from your alerts to MISP. URLs can contain user names, session tokens or other personal data in the query string. If that matters, remove `data.url` from `fields`. With `debug` enabled, alert data is also written to `integrations.log`.
- **Internal names.** Put all your internal and company domains into `ignore_domains`. Internal host names otherwise end up in MISP queries and, with `push_sightings`, possibly in sightings.
- **Sightings.** With `push_sightings` enabled, every match adds a sighting in MISP. If your MISP shares sightings with other organisations, they see that the IoC was observed (by your organisation).
- **Secrets.** The auth key is stored in plain text in `ossec.conf`, which is readable by `root` and the `wazuh` group only. Keep it that way, use a dedicated MISP user, limit the key to the manager IPs and rotate it periodically.
- **Cluster.** Keep the script and the `<integration>` blocks identical on all manager nodes. Rules are synced from the master.

---

## Running in Docker

For [wazuh-docker](https://github.com/wazuh/wazuh-docker), mount the script and the rules into each manager container, e.g. in `docker-compose.yml`:

```yaml
services:
  wazuh.master:
    volumes:
      - ./scripts/custom-misp_ioc.py:/var/ossec/integrations/custom-misp_ioc.py
      - ./rules/misp_ioc_rules.xml:/var/ossec/etc/rules/misp_ioc_rules.xml
```

Set the permissions on the host files so that the container user `wazuh` can read and execute them (`chmod 750` on the script, readable rules file). The `<integration>` block goes into the `ossec.conf` you mount into the container.

---

## Migrating from `custom-misp_file_hashes.py`

This integration replaces the earlier FIM-only `custom-misp_file_hashes.py` and covers all of its functionality.

1. In `ossec.conf`, change `<name>custom-misp_file_hashes.py</name>` to `<name>custom-misp_ioc.py</name>`. The options `tags`, `push_sightings`, `sightings_source`, `timeout`, `retries` and `debug` work the same.
2. Replace `misp_file_hashes.xml` with `rules/misp_ioc_rules.xml` and remove the old script from `/var/ossec/integrations/`.
3. Update dashboards, active responses and custom rules:

| Old | New |
|-----|-----|
| rule `100802` (hash matched) | rule `100821` |
| rules `100803`, `100804` (errors) | rules `100822`–`100824` |
| rule `100801` (hash not found) | no event, unknown values produce nothing |
| `data.misp_file_hashes.*` | `data.misp_ioc.*` |
| `data.misp_file_hashes.source.file` | `data.misp_ioc.source.file` |
