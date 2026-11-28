"""Tests for hashcat cracked-line password extraction.

The hashcat -m 22000 cracked line is `WPA*...:password`; the WPA hash uses
'*' separators and contains no ':', so the password is everything after the
first ':' and must preserve any ':' inside the password.
"""

from wifite.tools.hashcat import HashcatCracker


def test_simple_password():
    assert HashcatCracker._extract_cracked_key('WPA*01*abc*def:password') == 'password'


def test_password_with_colons_is_not_truncated():
    line = 'WPA*01*abc*def*ghi:pa:ss:word'
    # rsplit(':',1)[-1] used to return just 'word'.
    assert HashcatCracker._extract_cracked_key(line) == 'pa:ss:word'


def test_password_spaces_preserved():
    assert HashcatCracker._extract_cracked_key('WPA*01*x:  spaced pw ') == '  spaced pw '


def test_line_without_colon_returned_as_is():
    assert HashcatCracker._extract_cracked_key('nocolon') == 'nocolon'
