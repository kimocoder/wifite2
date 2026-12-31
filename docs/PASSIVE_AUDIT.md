# Offline Wi-Fi configuration audit

The offline audit reads a saved airodump-ng CSV. It does not start a scan,
change interfaces, connect to a network, or transmit packets.

```sh
python3 -m wifite.util.passive_audit scan-01.csv
python3 -m wifite.util.passive_audit scan-01.csv --bssid AA:BB:CC:DD:EE:FF --json
```

Repeat `--bssid` to restrict the report to specific access points. The JSON
report contains the observed SSIDs and BSSIDs, findings, supporting scan
fields, and limitations; it does not include the CSV key or client rows.

The scan can show open networks, WEP, legacy WPA, TKIP, possible WPA2/WPA3
transition mode, Enhanced Open (OWE), and security differences between
access points advertising the same SSID. A shared SSID is normal in many
deployments: a mismatch is a prompt to check the inventory, not proof of a
rogue device. OWE encrypts traffic but does not authenticate the network.

The CSV does not establish WPS, protected management frame (PMF), client
isolation, or enterprise certificate validation settings. To assess those
settings, an administrator can provide a JSON file keyed by
BSSID. Values must reflect a current, independently verified configuration:

```json
{
  "AA:BB:CC:DD:EE:FF": {
    "wps": "enabled", "wps_pin": "enabled", "wps_lockout": "disabled",
    "pmf": "optional", "eap_server_validation": "disabled",
    "guest": true, "client_isolation": "disabled"
  }
}
```

```sh
python3 -m wifite.util.passive_audit scan-01.csv --config ap-settings.json --json
```

`wps`, `wps_pin`, `wps_lockout`, `eap_server_validation`, and
`client_isolation` accept `enabled`, `disabled`, or `unknown`. `pmf` accepts
`required`, `optional`, `disabled`, or `unknown`; `guest` is a boolean.
Missing values are unknown. Findings
derived from this file are labeled as supplied configuration and are not
claimed to have been observed over the air.

An enabled WPS PIN and a missing lockout are security concerns, but they do
not by themselves prove a particular Pixie Dust vulnerability. Confirm device
and firmware exposure against vendor advisories and approved testing results.

An audit of an authorized deployment should also verify firmware maintenance,
management access, credential strength, client isolation where appropriate,
authentication server and certificate settings, and the approved AP inventory.
Those controls cannot be determined from this CSV. Missing or hidden fields
are not evidence that a setting is safe or absent.

References: [CISA home-network guidance](https://www.cisa.gov/sites/default/files/publications/20-02019b%20-%20Telework_Essentials-08272020-508v2.pdf),
[CISA Wi-Fi configuration guidance](https://www.cisa.gov/sites/default/files/2024-12/NIFOG%202.02_508%20FINAL%20VERSION%2012%2003%202024.pdf),
and [NIST guidance on wireless security and WPS](https://nvlpubs.nist.gov/nistpubs/ir/2022/NIST.IR.8235.pdf).
See also [CERT/CC's WPS PIN advisory](https://www.kb.cert.org/vuls/id/723755)
and [CISA's enterprise Wi-Fi guidance](https://www.cisa.gov/sites/default/files/publications/A_Guide_to_Securing_Networks_for_Wi-Fi.pdf).
