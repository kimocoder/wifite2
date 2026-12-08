#!/usr/bin/env python
# -*- coding: utf-8 -*-
import unittest
from unittest.mock import patch, mock_open, MagicMock

from wifite.tools import nexmon_nh


class TestApplyPatches(unittest.TestCase):
    def test_apply_returns_false_when_lib_not_loaded(self):
        with patch.object(nexmon_nh, '_on', return_value=False):
            self.assertFalse(nexmon_nh.apply_patches())

    def test_apply_returns_true_when_lib_loaded(self):
        with patch.object(nexmon_nh, '_on', return_value=True), \
                patch.object(nexmon_nh, '_target', return_value=True):
            self.assertTrue(nexmon_nh.apply_patches())

    def test_apply_is_idempotent(self):
        with patch.object(nexmon_nh, '_on', return_value=True), \
                patch.object(nexmon_nh, '_target', return_value=True):
            first = nexmon_nh.apply_patches()
            second = nexmon_nh.apply_patches()
        self.assertTrue(first)
        self.assertTrue(second)

    def test_apply_patches_returns_false_on_import_error(self):
        with patch.object(nexmon_nh, '_on', return_value=True), \
                patch.dict('sys.modules', {'wifite.tools.airmon': None}):
            self.assertFalse(nexmon_nh.apply_patches())


class TestOn(unittest.TestCase):
    def test_on_detects_lib_in_maps(self):
        maps = '7f0000000000-7f0000001000 r-xp 00000000 00:00 0 /usr/lib/libnexmonkali.so\n'
        with patch('builtins.open', mock_open(read_data=maps)):
            self.assertTrue(nexmon_nh._on())

    def test_on_detects_lib_in_maps_with_escaped_spaces(self):
        maps = ('7f0000000000-7f0000001000 r-xp 00000000 00:00 0 '
                '/usr/lib/libnexmonkali.so\\040(deleted)\n')
        with patch('builtins.open', mock_open(read_data=maps)):
            self.assertTrue(nexmon_nh._on())

    def test_on_falls_back_to_ld_preload(self):
        with patch('builtins.open', side_effect=OSError), \
                patch.dict(nexmon_nh.os.environ, {'LD_PRELOAD': '/x/libnexmonkali.so'}):
            self.assertTrue(nexmon_nh._on())

    def test_on_returns_false_when_nothing_found(self):
        with patch('builtins.open', side_effect=OSError), \
                patch.dict(nexmon_nh.os.environ, {'LD_PRELOAD': ''}):
            self.assertFalse(nexmon_nh._on())


class TestTarget(unittest.TestCase):
    def test_target_broadcom_driver(self):
        with patch('wifite.tools.nexmon_nh.os.readlink',
                   return_value='/sys/bus/sdio/drivers/brcmfmac'):
            self.assertTrue(nexmon_nh._target('wlan0'))

    def test_target_non_broadcom_driver(self):
        with patch('wifite.tools.nexmon_nh.os.readlink',
                   return_value='/sys/bus/pci/drivers/iwlwifi'):
            self.assertFalse(nexmon_nh._target('wlan0'))

    def test_target_missing_driver_link(self):
        with patch('wifite.tools.nexmon_nh.os.readlink',
                   side_effect=OSError):
            self.assertFalse(nexmon_nh._target('wlan0'))