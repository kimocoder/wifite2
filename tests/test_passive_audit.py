import csv
import json
import subprocess
import sys

import pytest

from wifite.util.passive_audit import assess, read_configuration, read_observations


HEADER = ["BSSID", "First time seen", "Last time seen", "channel", "Speed",
          "Privacy", "Cipher", "Authentication", "Power", "# beacons", "# IV",
          "LAN IP", "ID-length", "ESSID", "Key"]


def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(HEADER)
        writer.writerows(rows)
        writer.writerow(["Station MAC", "First time seen", "BSSID"])
        writer.writerow(["00:00:00:00:00:99", "", "00:00:00:00:00:01"])


def row(bssid, privacy, cipher="", auth="", name="Example", key=""):
    return [bssid, "", "", "6", "54", privacy, cipher, auth, "-40", "1", "0", "", "7", name, key]


@pytest.mark.parametrize("privacy,cipher,auth,expected", [
    ("OPN", "", "", {"unencrypted_open"}),
    ("WEP", "WEP", "", {"legacy_wep"}),
    ("WPA2 WPA", "CCMP TKIP", "PSK", {"legacy_wpa", "legacy_tkip"}),
    ("WPA2 WPA3", "CCMP", "PSK SAE", {"wpa3_transition"}),
    ("OPN", "CCMP", "OWE", {"enhanced_open"}),
    ("", "", "", {"security_unknown"}),
    ("WPA2", "CCMP", "PSK", set()),
])
def test_security_classification(tmp_path, privacy, cipher, auth, expected):
    path = tmp_path / "scan.csv"
    write_csv(path, [row("aa:bb:cc:dd:ee:01", privacy, cipher, auth)])
    report = assess(read_observations(path))
    assert {f["code"] for f in report["findings"]} == expected
    assert len(report["observations"]) == 1  # station rows are not APs


def test_name_mismatch_is_review_not_rogue_assertion(tmp_path):
    path = tmp_path / "scan.csv"
    write_csv(path, [row("aa:bb:cc:dd:ee:01", "WPA2", "CCMP", "PSK"),
                     row("aa:bb:cc:dd:ee:02", "OPN")])
    findings = assess(read_observations(path))["findings"]
    mismatch = [f for f in findings if f["code"] == "same_ssid_different_security"]
    assert len(mismatch) == 2
    assert all(f["severity"] == "review" for f in mismatch)


def test_scoping_comma_name_and_key_exclusion(tmp_path):
    path = tmp_path / "scan.csv"
    write_csv(path, [row("aa:bb:cc:dd:ee:01", "WPA2", "CCMP", "PSK", "Name, Inc", "secret"),
                     row("aa:bb:cc:dd:ee:02", "OPN")])
    report = assess(read_observations(path, ["AA:BB:CC:DD:EE:01"]))
    assert [ap["essid"] for ap in report["observations"]] == ["Name, Inc"]
    assert "secret" not in json.dumps(report)
    assert not report["findings"]


def test_unquoted_commas_and_control_characters(tmp_path):
    path = tmp_path / "scan.csv"
    # Some airodump versions write ESSID commas without CSV quoting.
    path.write_text(",".join(HEADER) + "\nAA:BB:CC:DD:EE:01,,,,,OPN,,,,,,,,name,part,secret\n")
    assert read_observations(path)[0]["essid"] == "name,part"
    write_csv(path, [row("aa:bb:cc:dd:ee:01", "OPN", name="x\x1b[31m")])
    run = subprocess.run([sys.executable, "-m", "wifite.util.passive_audit", str(path)],
                         capture_output=True, text=True, check=True)
    assert "\x1b" not in run.stdout
    assert "\\u001b" in run.stdout


def test_json_cli_and_invalid_input(tmp_path):
    path = tmp_path / "scan.csv"
    write_csv(path, [row("aa:bb:cc:dd:ee:01", "WEP")])
    cmd = [sys.executable, "-m", "wifite.util.passive_audit", str(path)]
    run = subprocess.run(cmd + ["--json"], capture_output=True, text=True, check=True)
    assert json.loads(run.stdout)["findings"][0]["code"] == "legacy_wep"
    run = subprocess.run(cmd + ["--bssid", "invalid"], capture_output=True, text=True)
    assert run.returncode == 2
    assert "BSSID filters" in run.stderr
    path.write_text("not a scan\n")
    with pytest.raises(ValueError, match="header"):
        read_observations(path)
    path.write_text("BSSID,incorrect,columns\n")
    with pytest.raises(ValueError, match="columns"):
        read_observations(path)


def test_supplied_configuration_is_distinguished_from_scan(tmp_path):
    path = tmp_path / "scan.csv"
    config_path = tmp_path / "config.json"
    write_csv(path, [row("aa:bb:cc:dd:ee:01", "WPA2", "CCMP", "PSK")])
    config_path.write_text(json.dumps({"aa:bb:cc:dd:ee:01": {"wps": "enabled", "pmf": "optional"}}))
    report = assess(read_observations(path), read_configuration(config_path))
    findings = {item["code"]: item for item in report["findings"]}
    assert set(findings) == {"wps_enabled", "pmf_not_required"}
    assert findings["wps_enabled"]["provided_configuration"] == {"wps": "enabled"}
    assert findings["pmf_not_required"]["provided_configuration"] == {"pmf": "optional"}
    assert "pmf" not in findings["pmf_not_required"]["evidence"]


def test_supplied_wps_enterprise_and_guest_controls(tmp_path):
    path = tmp_path / "scan.csv"
    config_path = tmp_path / "config.json"
    write_csv(path, [row("aa:bb:cc:dd:ee:01", "WPA2", "CCMP", "MGT")])
    config_path.write_text(json.dumps({"aa:bb:cc:dd:ee:01": {
        "wps_pin": "enabled", "wps_lockout": "disabled", "eap_server_validation": "disabled",
        "guest": True, "client_isolation": "disabled"}}))
    report = assess(read_observations(path), read_configuration(config_path))
    assert {item["code"] for item in report["findings"]} == {
        "wps_pin_enabled", "wps_pin_no_lockout", "eap_server_validation_disabled", "guest_isolation_disabled"}
    assert all("provided_configuration" in item for item in report["findings"])


@pytest.mark.parametrize("value", [
    [], {"bad-bssid": {}}, {"aa:bb:cc:dd:ee:01": {"pmf": "on"}},
    {"aa:bb:cc:dd:ee:01": {"wps": True}}, {"aa:bb:cc:dd:ee:01": {"extra": "yes"}},
    {"aa:bb:cc:dd:ee:01": {"guest": "true"}},
])
def test_invalid_configuration_is_rejected(tmp_path, value):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        read_configuration(path)
