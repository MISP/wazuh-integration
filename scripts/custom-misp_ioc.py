#!/var/ossec/framework/python/bin/python3
"""Wazuh integration: look up IPs, domains, URLs and file hashes of an alert in MISP.

Called by wazuh-integratord as:
    custom-misp_ioc.py <alert.json> <api_key> <misp_url> [debug] [<file>.options]

For every IoC MISP knows, one JSON event is sent back to wazuh-analysisd
(see misp_ioc_rules.xml). Unknown values produce no event.
"""

import ipaddress
import json
import os
import re
import sys
from socket import AF_UNIX, SOCK_DGRAM, socket

import requests

WAZUH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = f"{WAZUH}/logs/integrations.log"
SOCKET_ADDR = f"{WAZUH}/queue/sockets/queue"

# Alert fields (dot notation) that are searched for IoCs. Override with the "fields" option.
DEFAULT_FIELDS = [
    # generic decoders (sshd, firewalls, web servers, ...)
    "data.srcip",
    "data.dstip",
    "data.url",
    # Sysmon: 1/6/7/15 hashes, 3 network connection, 22 DNS query
    "data.win.eventdata.hashes",
    "data.win.eventdata.sourceIp",
    "data.win.eventdata.destinationIp",
    "data.win.eventdata.destinationHostname",
    "data.win.eventdata.queryName",
    # Suricata EVE JSON
    "data.src_ip",
    "data.dest_ip",
    "data.dns.rrname",
    "data.http.hostname",
    "data.tls.sni",
    # Office 365 / Entra ID
    "data.office365.ClientIP",
    # FIM
    "syscheck.md5_after",
    "syscheck.sha1_after",
    "syscheck.sha256_after",
]

HASH_RE = re.compile(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}")
DOMAIN_RE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
# Sysmon writes hashes as "SHA1=...,MD5=...,SHA256=...,IMPHASH=..."
SYSMON_HASHES_RE = re.compile(r"(?:[A-Z0-9]+=[A-Fa-f0-9]+,?)+")
# never sent to MISP, in addition to the "ignore_domains" option
INTERNAL_SUFFIXES = ["local", "localdomain", "lan", "home", "internal", "intranet", "corp", "arpa"]

options = {}
debug_enabled = False


class MispError(Exception):
    def __init__(self, code, description):
        super().__init__(description)
        self.code = code
        self.description = description


def debug(msg):
    if debug_enabled:
        with open(LOG_FILE, "a") as f:
            f.write(f"misp_ioc: {msg}\n")


def get_field(alert, path):
    value = alert
    for key in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def split_values(raw):
    """Turn one field value into candidate IoC strings."""
    raw = str(raw).strip()
    if SYSMON_HASHES_RE.fullmatch(raw):
        return [
            v for k, v in (p.split("=", 1) for p in raw.split(",") if p)
            if k.upper() != "IMPHASH"
        ]
    return [raw]


def classify(value, ignore_domains):
    """Return the normalised IoC value, or None if it is not worth a lookup."""
    if value.lower().startswith(("http://", "https://")):
        return value
    v = value.lower().rstrip(".")
    try:
        # private, loopback, link-local etc. never leave the network
        return v if ipaddress.ip_address(v).is_global else None
    except ValueError:
        pass
    if HASH_RE.fullmatch(v):
        return v
    if DOMAIN_RE.fullmatch(v) and not any(
        v == d or v.endswith("." + d) for d in ignore_domains + INTERNAL_SUFFIXES
    ):
        return v
    return None


def extract_iocs(alert, fields, ignore_domains):
    """Return {ioc_value: alert_field} for all IoCs in the given fields."""
    iocs = {}
    for field in fields:
        raw = get_field(alert, field)
        for item in raw if isinstance(raw, list) else [raw]:
            if item in (None, ""):
                continue
            for candidate in split_values(item):
                ioc = classify(candidate, ignore_domains)
                if ioc:
                    iocs.setdefault(ioc, field)
    return iocs


def misp_post(misp_url, api_key, endpoint, payload):
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": api_key,
        "User-Agent": "wazuh-misp-ioc",
    }
    retries = options.get("retries", 3)
    for attempt in range(retries + 1):
        try:
            r = requests.post(
                f"{misp_url}{endpoint}",
                json=payload,
                headers=headers,
                timeout=options.get("timeout", 10),
            )
        except requests.Timeout:
            debug(f"timeout, {retries - attempt} retries left")
            continue
        except requests.RequestException as e:
            raise MispError("connection", f"Cannot reach MISP: {e}")
        if r.status_code == 403:
            raise MispError(403, "Check credentials, permissions and allowed IPs of the auth key")
        if r.status_code == 429:
            raise MispError(429, "API rate limit reached")
        if r.status_code != 200:
            raise MispError(r.status_code, f"API request failed: {r.text[:200]}")
        return r.json()
    raise MispError(408, "API request timed out")


def tag_filter():
    """MISP restSearch "tags" value: any of "tags", none of "exclude_tags"."""
    include, exclude = options.get("tags", []), options.get("exclude_tags", [])
    if not exclude:
        return include
    return {"OR": include, "NOT": exclude} if include else {"NOT": exclude}


def search_misp(misp_url, api_key, values):
    payload = {
        "value": values,
        "to_ids": 1,
        "deleted": 0,
        "enforceWarninglist": int(options.get("enforce_warninglist", True)),
        # event tags are merged into each attribute's "Tag" list, see build_matches
        "includeEventTags": 1,
        "includeContext": 0,
        "returnFormat": "json",
        "limit": options.get("max_matches", 50),
    }
    if tag_filter():
        payload["tags"] = tag_filter()
    debug(f"restSearch payload: {json.dumps(payload)}")
    return misp_post(misp_url, api_key, "/attributes/restSearch", payload).get(
        "response", {}
    ).get("Attribute", [])


def build_matches(alert, iocs, attributes, misp_url):
    """One result message per (IoC, MISP event)."""
    matches = {}
    rule = alert.get("rule", {})
    for attr in attributes:
        event = attr.get("Event", {})
        # composite attributes like "domain|ip" or "filename|sha256" match on either part
        for part in str(attr.get("value", "")).lower().split("|"):
            if part not in iocs or (part, event.get("uuid")) in matches:
                continue
            matches[(part, event.get("uuid"))] = {
                "integration": "misp_ioc",
                "misp_ioc": {
                    "value": part,
                    "field": iocs[part],
                    "type": attr.get("type"),
                    "category": attr.get("category"),
                    "attribute_uuid": attr.get("uuid"),
                    "event_id": event.get("id"),
                    "event_uuid": event.get("uuid"),
                    "event_info": event.get("info"),
                    "tags": sorted({t.get("name") for t in attr.get("Tag", []) if t.get("name")}),
                    "permalink": f"{misp_url}/events/view/{event.get('uuid')}/searchFor:{attr.get('uuid')}",
                    "source": {
                        "alert_id": alert.get("id"),
                        "file": get_field(alert, "syscheck.path"),
                        "rule_id": rule.get("id"),
                        "rule_level": rule.get("level"),
                        "rule_description": rule.get("description"),
                    },
                },
            }
    return list(matches.values())


def send_msg(msg, agent=None):
    if not agent or agent.get("id") == "000":
        string = f"1:misp_ioc:{json.dumps(msg)}"
    else:
        location = "[{0}] ({1}) {2}".format(agent["id"], agent["name"], agent.get("ip", "any"))
        location = location.replace("|", "||").replace(":", "|:")
        string = f"1:{location}->misp_ioc:{json.dumps(msg)}"
    debug(f"sending: {string}")
    sock = socket(AF_UNIX, SOCK_DGRAM)
    sock.connect(SOCKET_ADDR)
    sock.send(string.encode())
    sock.close()


def main(args):
    global options, debug_enabled
    if len(args) < 4:
        sys.exit("usage: custom-misp_ioc.py <alert.json> <api_key> <misp_url> [debug] [options]")
    alert_file, api_key, misp_url = args[1], args[2], args[3].rstrip("/")
    debug_enabled = "debug" in args[4:]
    options_file = next((a for a in args[4:] if a.endswith("options")), None)
    if options_file:
        with open(options_file) as f:
            options = json.load(f)
    debug_enabled = debug_enabled or options.get("debug", False) is True

    with open(alert_file, "rb") as f:
        alert = json.loads(f.read().decode("utf-8", errors="replace"))

    # never look up our own results, that would loop
    if "misp" in alert.get("rule", {}).get("groups", []):
        return

    iocs = extract_iocs(
        alert,
        options.get("fields", DEFAULT_FIELDS),
        [d.lower() for d in options.get("ignore_domains", [])],
    )
    debug(f"alert {alert.get('id')} rule {alert.get('rule', {}).get('id')}: IoCs {iocs}")
    if not iocs:
        return

    try:
        attributes = search_misp(misp_url, api_key, list(iocs))
        matches = build_matches(alert, iocs, attributes, misp_url)
        if matches and options.get("push_sightings"):
            misp_post(misp_url, api_key, "/sightings/add", {
                "values": sorted({m["misp_ioc"]["value"] for m in matches}),
                "source": options.get("sightings_source", "wazuh"),
            })
    except MispError as e:
        debug(f"error {e.code}: {e.description}")
        if e.code == 429 and not options.get("report_rate_limit", True):
            sys.exit(2)
        send_msg({"integration": "misp_ioc", "misp_ioc": {"error": e.code, "description": e.description}})
        sys.exit(2)

    debug(f"{len(matches)} match(es)")
    for msg in matches:
        send_msg(msg, alert.get("agent"))


if __name__ == "__main__":
    main(sys.argv)
