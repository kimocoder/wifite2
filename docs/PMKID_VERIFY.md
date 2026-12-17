# Offline WPA2 PMKID credential verification

This utility verifies one supplied WPA/WPA2-Personal credential against one
previously obtained hashcat mode 22000 `WPA*01` PMKID record. It uses Python's
standard library and does not require hashcat or a GPU.

```sh
python3 -m wifite.util.pmkid_verify record.22000
```

Enter the passphrase at the prompt. The credential is not printed or accepted
as a command-line argument. An 8–63 character printable ASCII passphrase or a
64-digit raw hexadecimal PSK is supported. Exit status 0 means a match, 1 means
no match, and 2 means invalid input or an error. The file must have exactly one
nonempty PMKID record with a known SSID.

The record contains an authenticator-specific PMKID. A mismatch does not prove
the credential is wrong: incomplete, incorrectly identified, non-PSK, or
different PMKID variants may not validate with this method. This utility does
not verify `WPA*02` EAPOL records, WPA3 SAE handshakes, or 802.1X credentials.
It checks a single candidate and does not perform wordlist or mask attacks;
Wifite's existing hashcat integration supports those separately.

The regression test uses the published [hashcat mode 22000 self-test
vector](https://github.com/hashcat/hashcat/blob/master/src/modules/module_22000.c).
