# MISP IoC integration: troubleshooting

See the [README](README.md) for installation and configuration.

## Where to look

| Log | Contains |
|-----|----------|
| `/var/ossec/logs/ossec.log` | `wazuh-integratord` start/errors, rule loading errors, duplicate rule IDs |
| `/var/ossec/logs/integrations.log` | Script output with `"debug": true`: extracted IoCs, MISP request, matches |
| `/var/ossec/logs/alerts/alerts.json` | Resulting alerts |

For more `integratord` output, set `integrator.debug=2` in `/var/ossec/etc/internal_options.conf` and restart the manager.

## Manual test run

Create a MISP event with an IDS-flagged `ip-src` attribute set to a **public** IP you control (private and documentation ranges are never sent to MISP), then run on the manager:

```bash
cat > /tmp/misp-ioc-test.json <<'EOF'
{"id": "test.1",
 "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success.", "groups": ["syslog", "sshd", "authentication_success"]},
 "agent": {"id": "000", "name": "wazuh-manager"},
 "data": {"srcip": "<YOUR PUBLIC TEST IP>"}}
EOF
chown root:wazuh /tmp/misp-ioc-test.json && chmod 640 /tmp/misp-ioc-test.json

sudo -u wazuh /var/ossec/integrations/custom-misp_ioc.py \
  /tmp/misp-ioc-test.json "YOUR_MISP_AUTH_KEY" "https://misp.your-company.example" debug
echo "exit code: $?"
tail -5 /var/ossec/logs/integrations.log
```

Expected: exit code `0`, `1 match(es)` in `integrations.log`, and a rule 100821 alert shortly after. Remove the test file and the key from your shell history, and delete the test event in MISP afterwards.

## Script exit codes

| Code | Meaning |
|------|---------|
| `0` | OK: matches sent, no match, or no IoC in the alert |
| `1` | Script error: wrong arguments, unreadable alert/options file, invalid JSON in `<options>`, Wazuh queue not available. Python prints a traceback when run manually. |
| `2` | MISP query failed. An error alert (100822–100824) was sent. |

## Common problems

| Symptom | Check |
|---------|-------|
| `integratord` doesn't mention `custom-misp_ioc.py` | `<integration>` block inside `<ossec_config>`? File name starts with `custom-`? Permissions `root:wazuh 750`? |
| Script never runs | Does the alert have one of the configured groups (`rule.groups`)? Is its level ≥ 3? |
| `IoCs {}` in `integrations.log` | The value is not in one of the `fields`, or it is a private IP / internal domain / `ignore_domains` entry. Compare the alert JSON with the field list. |
| IoCs extracted, but no match | Check the value with the `curl` from the README (step 1). IDS flag set? On a warninglist? Excluded by `tags` / `exclude_tags`? The `restSearch payload` line in `integrations.log` shows what was sent. |
| Matches in `integrations.log`, but no alert | Rules not loaded or ID collision: `grep duplicated /var/ossec/logs/ossec.log`. Test with `wazuh-logtest`. |
| Rule 100822 (403) | Auth key wrong or deleted, allowed IPs of the key don't include the manager, user disabled. |
| Rule 100823 (429) / many 100824 with 408 | Too many requests: narrow the integration filter, see [Operational notes](EXAMPLES.md#operational-notes). If MISP's rate limit is monitored elsewhere, set `"report_rate_limit": false`. |
| Rule 100824 with `connection` and `SSLError` | The MISP certificate is not trusted, see [MISP with an internal CA](#misp-with-an-internal-ca). |

## MISP with an internal CA

The script verifies the MISP certificate against the CA bundle of the Wazuh Python, **not** the system trust store. If your MISP uses a certificate from an internal CA, append the CA certificate (PEM) to that bundle:

```bash
CA_BUNDLE=$(/var/ossec/framework/python/bin/python3 -c 'import certifi; print(certifi.where())')
cat /path/to/your-internal-ca.pem >> "$CA_BUNDLE"
```

Wazuh upgrades replace this file, so repeat this after every upgrade. Do not disable certificate verification.
