"""Offline verification against hashcat's published mode 22000 self-test."""

from unittest.mock import patch

import pytest

from wifite.util.pmkid_verify import PMKIDRecord, main


# https://github.com/hashcat/hashcat/blob/master/src/modules/module_22000.c
RECORD = ("WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*"
          "f4747f87f9f4*686173686361742d6573736964***")


def test_published_hashcat_test_vector():
    record = PMKIDRecord.parse(RECORD)
    assert record.verify("hashcat!")
    assert not record.verify("hashcat?")


def test_raw_psk_matches_passphrase():
    import hashlib
    record = PMKIDRecord.parse(RECORD)
    psk = hashlib.pbkdf2_hmac("sha1", b"hashcat!", record.ssid, 4096, 32).hex()
    assert record.verify(psk)
    assert not record.verify("00" * 32)


@pytest.mark.parametrize("value", ["short", "x" * 64, "space\ninside", "pässword"])
def test_invalid_credentials(value):
    with pytest.raises(ValueError):
        PMKIDRecord.parse(RECORD).verify(value)


@pytest.mark.parametrize("line", [
    RECORD.replace("WPA*01", "WPA*02"),
    RECORD.replace("4d4fe7", "zz4fe7"),
    RECORD.replace("fc690c158264", "fc69"),
    RECORD.replace("686173686361742d6573736964", ""),
    RECORD + "00", RECORD + "*", "garbage",
])
def test_invalid_or_unsupported_records_are_rejected(line):
    with pytest.raises(ValueError):
        PMKIDRecord.parse(line)


def test_cli_never_prints_candidate(tmp_path, capsys):
    path = tmp_path / "record.22000"
    path.write_text(RECORD + "\n")
    with patch("wifite.util.pmkid_verify.getpass.getpass", return_value="hashcat!"):
        assert main([str(path)]) == 0
    output = capsys.readouterr()
    assert "matches" in output.out
    assert "hashcat!" not in output.out + output.err
    with patch("wifite.util.pmkid_verify.getpass.getpass", return_value="wrongkey"):
        assert main([str(path)]) == 1


def test_cli_rejects_multiple_records_before_prompt(tmp_path):
    path = tmp_path / "record.22000"
    path.write_text(RECORD + "\n" + RECORD + "\n")
    with patch("wifite.util.pmkid_verify.getpass.getpass") as prompt:
        assert main([str(path)]) == 2
    prompt.assert_not_called()


def test_cli_rejects_large_input_before_prompt(tmp_path):
    path = tmp_path / "record.22000"
    path.write_text("x" * 4097)
    with patch("wifite.util.pmkid_verify.getpass.getpass") as prompt:
        assert main([str(path)]) == 2
    prompt.assert_not_called()
