#!/usr/bin/env python
# -*- coding: utf-8 -*-*

from ..util.color import Color
from ..config import Configuration

import os
import re
import tempfile
import time
from json import loads, dumps


class CrackResult:
    """ Abstract class containing results from a crack session """

    # File to save cracks to, in PWD
    cracked_file = Configuration.cracked_file

    def __init__(self):
        self.date = int(time.time())
        self.readable_date = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.date))

    def dump(self):
        raise NotImplementedError('Subclasses must implement dump()')

    def to_dict(self):
        raise NotImplementedError('Subclasses must implement to_dict()')

    def print_single_line(self, longest_essid):
        raise NotImplementedError('Subclasses must implement print_single_line()')

    def print_single_line_prefix(self, longest_essid):
        essid = self.essid or 'N/A'
        Color.p('{W} ')
        Color.p('{C}%s{W}' % essid.ljust(longest_essid))
        Color.p('  ')
        Color.p('{GR}%s{W}' % self.bssid.ljust(17))
        Color.p('  ')
        Color.p('{D}%s{W}' % self.readable_date.ljust(19))
        Color.p('  ')

    @staticmethod
    def _backup_unreadable(name):
        """Move an unreadable cracked file aside so no data is silently lost."""
        try:
            backup = '%s.corrupt-%d' % (name, int(time.time()))
            os.replace(name, backup)
            Color.pl('{!} {O}Backed up unreadable %s to %s{W}' % (name, backup))
        except OSError:
            pass

    @staticmethod
    def _atomic_write_json(name, data):
        """Write JSON to `name` atomically (temp file + fsync + os.replace)."""
        directory = os.path.dirname(os.path.abspath(name)) or '.'
        fd, tmp = tempfile.mkstemp(dir=directory, prefix='.cracked-', suffix='.tmp')
        try:
            with os.fdopen(fd, 'w') as fid:
                fid.write(dumps(data, indent=2))
                fid.flush()
                os.fsync(fid.fileno())
            os.replace(tmp, name)
        except Exception:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def save(self):
        """ Adds this crack result to the cracked file and saves it. """
        name = CrackResult.cracked_file
        saved_results = []
        if os.path.exists(name):
            try:
                with open(name) as fid:
                    saved_results = loads(fid.read())
            except (ValueError, TypeError, OSError) as e:
                # Never overwrite a file we could not parse -- that would drop
                # every previously-saved result. Back it up and start fresh.
                Color.pl('{!} {O}Could not read %s (%s); backing it up before '
                         'saving{W}' % (name, str(e)))
                self._backup_unreadable(name)
                saved_results = []
        if not isinstance(saved_results, list):
            Color.pl('{!} {O}%s did not contain a list; backing it up before '
                     'saving{W}' % name)
            self._backup_unreadable(name)
            saved_results = []

        # Check for duplicates (tolerating malformed entries).
        this_dict = self.to_dict()
        this_dict.pop('date')
        for entry in saved_results:
            if not isinstance(entry, dict):
                continue
            this_dict['date'] = entry.get('date')
            if entry == this_dict:
                # Skip if we already saved this BSSID+ESSID+TYPE+KEY
                Color.pl('{+} {C}%s{O} already exists in {G}%s{O}, skipping.' % (
                    self.essid, Configuration.cracked_file))
                return

        saved_results.append(self.to_dict())
        self._atomic_write_json(name, saved_results)
        Color.pl('{+} saved result to {C}%s{W} ({G}%d total{W})'
                 % (name, len(saved_results)))

    @classmethod
    def display(cls, result_type):
        """ Show targets from results file """
        name = cls.cracked_file
        what = 'cracked' if result_type == 'cracked' else 'ignored'
        if not os.path.exists(name):
            Color.pl('{!} {O}No %s results recorded yet{W}' % what)
            return

        targets = cls.load_all()
        only_cracked = result_type == 'cracked'

        if only_cracked:
            targets = [item for item in targets if item.get('type') != 'IGN']
        else:
            targets = [item for item in targets if item.get('type') == 'IGN']

        if len(targets) == 0:
            Color.pl('{!} {O}No %s results recorded yet{W}' % what)
            return

        Color.pl('\n{+} Displaying {G}%d{W} %s target(s) from {C}%s{W}\n' % (
            len(targets), result_type, cls.cracked_file))

        results = sorted([cls.load(item) for item in targets], key=lambda x: x.date, reverse=True)
        longest_essid = max(len(result.essid or 'ESSID') for result in results)

        # Header
        Color.p('{D} ')
        Color.p('ESSID'.ljust(longest_essid))
        Color.p('  ')
        Color.p('BSSID'.ljust(17))
        Color.p('  ')
        Color.p('DATE'.ljust(19))
        Color.p('  ')
        Color.p('TYPE'.ljust(5))
        Color.p('  ')
        if only_cracked:
            Color.p('KEY')
            Color.pl('{D}')
            Color.p(' ' + '-' * (longest_essid + 17 + 19 + 5 + 11 + 12))
        Color.pl('{W}')
        # Results
        for result in results:
            result.print_single_line(longest_essid)
        Color.pl('')

    @classmethod
    def load_all(cls):
        if not os.path.exists(cls.cracked_file):
            return []
        try:
            with open(cls.cracked_file) as json_file:
                data = loads(json_file.read())
        except (ValueError, OSError):
            return []
        if not isinstance(data, list):
            # A malformed-but-valid-JSON file (dict, scalar, list of scalars)
            # must not crash callers that iterate dict entries.
            return []
        return [item for item in data if isinstance(item, dict)]

    @classmethod
    def load_ignored_bssids(cls, ignore_cracked=False):
        json = cls.load_all()
        ignored_bssids = [
            item.get('bssid', '')
            for item in json
            if item.get('type') == 'IGN'
        ]

        if not ignore_cracked:
            return ignored_bssids

        return ignored_bssids + [
            item.get('bssid', '')
            for item in json
            if item.get('type') != 'IGN'
        ]

    @classmethod
    def load_captured_bssids(cls, hs_dir):
        """Scan hs_dir for captured handshake/PMKID files and return list of BSSIDs."""
        bssids = set()
        if not os.path.isdir(hs_dir):
            return []

        bssid_re = re.compile(r'^(?:handshake|pmkid)_.+_([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})_', re.IGNORECASE)
        for fname in os.listdir(hs_dir):
            m = bssid_re.match(fname)
            if m:
                bssids.add(m.group(1).replace('-', ':').upper())

        return list(bssids)

    @staticmethod
    def load(json):
        """ Returns an instance of the appropriate object given a json instance """
        if not isinstance(json, dict):
            return None
        result = None
        kind = json.get('type')
        if kind == 'WPA':
            from .wpa_result import CrackResultWPA
            result = CrackResultWPA(bssid=json.get('bssid'),
                                    essid=json.get('essid'),
                                    handshake_file=json.get('handshake_file'),
                                    key=json.get('key'))
        elif kind == 'WEP':
            from .wep_result import CrackResultWEP
            result = CrackResultWEP(bssid=json.get('bssid'),
                                    essid=json.get('essid'),
                                    hex_key=json.get('hex_key'),
                                    ascii_key=json.get('ascii_key'))

        elif kind == 'WPS':
            from .wps_result import CrackResultWPS
            result = CrackResultWPS(bssid=json.get('bssid'),
                                    essid=json.get('essid'),
                                    pin=json.get('pin'),
                                    psk=json.get('psk'))

        elif kind == 'PMKID':
            from .pmkid_result import CrackResultPMKID
            result = CrackResultPMKID(bssid=json.get('bssid'),
                                      essid=json.get('essid'),
                                      pmkid_file=json.get('pmkid_file'),
                                      key=json.get('key'))

        elif kind == 'Evil Twin':
            from .eviltwin_result import CrackResultEvilTwin
            result = CrackResultEvilTwin(bssid=json.get('bssid'),
                                         essid=json.get('essid'),
                                         key=json.get('key'),
                                         clients_connected=json.get('clients_connected', 0),
                                         credential_attempts=json.get('credential_attempts', 0),
                                         validation_time=json.get('validation_time', 0.0),
                                         portal_template=json.get('portal_template', 'generic'))

        else:
            from .ignored_result import CrackResultIgnored
            result = CrackResultIgnored(bssid=json.get('bssid'),
                                        essid=json.get('essid'))

        result.date = json.get('date') or int(time.time())
        result.readable_date = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(result.date))
        return result

    @classmethod
    def ignore_target(cls, target):
        ignored_targets = cls.load_all()

        for ignored_target in ignored_targets:
            is_ignored = ignored_target.get('type') == 'IGN'
            bssid_match = target.bssid == ignored_target.get('bssid')
            essid_match = target.essid == ignored_target.get('essid')
            if is_ignored and bssid_match and essid_match:
                return

        from .ignored_result import CrackResultIgnored
        ignored_target = CrackResultIgnored(target.bssid, target.essid)
        ignored_target.save()

if __name__ == '__main__':
    # Deserialize WPA object
    Color.pl('\nCracked WPA:')
    json = loads(
        '{"bssid": "AA:BB:CC:DD:EE:FF", "essid": "Test Router", "key": "Key", "date": 1433402428, '
        '"handshake_file": "hs/capfile.cap", "type": "WPA"}')
    obj = CrackResult.load(json)
    obj.dump()

    # Deserialize WEP object
    Color.pl('\nCracked WEP:')
    json = loads(
        '{"bssid": "AA:BB:CC:DD:EE:FF", "hex_key": "00:01:02:03:04", "ascii_key": "abcde", '
        '"essid": "Test Router", "date": 1433402915, "type": "WEP"}')
    obj = CrackResult.load(json)
    obj.dump()

    # Deserialize WPS object
    Color.pl('\nCracked WPS:')
    json = loads(
        '{"psk": "the psk", "bssid": "AA:BB:CC:DD:EE:FF", "pin": "01234567", "essid": "Test Router", '
        '"date": 1433403278, "type": "WPS"}')
    obj = CrackResult.load(json)
    obj.dump()

    # Deserialize Ignored object
    Color.pl('\nIgnored:')
    json = loads(
        '{"bssid": "AA:BB:CC:DD:EE:FF", "essid": "Test Router", '
        '"date": 1433403278, "type": "IGN"}')
    obj = CrackResult.load(json)
    obj.dump()
