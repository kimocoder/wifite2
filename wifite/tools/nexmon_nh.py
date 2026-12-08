#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
libnexmonkali compatibility patch of wifite for nexmon kali nethunter phone
makes wifite skip iw monitor switch and use aireplay instead of scapy
only active when libnexmonkali loaded and interface is broadcom
Github@libnexmonkali: https://github.com/pr0misc/Libnexmonkali-Plus
"""

import os
import re

_LIB = 'libnexmonkali.so'
_ESC = re.compile(r'\\040|\\011|\\012|\\134')
_BCM = {'bcmsdh_sdmmc', 'dhd', 'brcmfmac'}


def _on():
    # check libnexmonkali loaded in current process
    try:
        with open('/proc/self/maps') as f:
            for line in f:
                # maxsplit 5 so path with spaces stays whole in parts 5
                parts = line.split(maxsplit=5)
                if len(parts) <= 5:
                    continue
                path = _ESC.sub(' ', parts[5].strip())
                path = path.removesuffix(' (deleted)')
                if os.path.basename(path).startswith(_LIB):
                    return True
    except OSError:
        pass
    # fallback check LD_PRELOAD
    return _LIB in os.environ.get('LD_PRELOAD', '')


def _target(interface):
    # check interface driver is broadcom
    try:
        link = f'/sys/class/net/{interface}/device/driver'
        driver_path = os.readlink(link)
        driver_name = os.path.basename(driver_path)
        return driver_name in _BCM
    except OSError:
        return False


def apply_patches():
    # main patch entry returns true if applied
    if not _on():
        return False

    try:
        from .airmon import Airmon
        from .iw import Iw

        # airmon start and do nothing 
        # libnexmonkali can not switch monitor via iw so just return name
        def start(cls, interface, *args, **kwargs):
            name = getattr(interface, 'interface', interface)
            Airmon.base_interface = name
            cls.use_ipiw = True
            return name

        Airmon.start = classmethod(start)

        # skip iw dev set type monitor which fails with -95
        original_is_monitor = Iw.__dict__['is_monitor']
        if isinstance(original_is_monitor, (classmethod, staticmethod)):
            original_is_monitor = original_is_monitor.__func__

        def is_monitor(interface, *args, **kwargs):
            if _on() and _target(interface):
                return True
            return original_is_monitor(interface, *args, **kwargs)

        Iw.is_monitor = staticmethod(is_monitor)

        # disable scapy deauth
        # libnexmonkali can not make scapy work
        # back to the aireplay
        from wifite.native import deauth as native_deauth

        native_deauth.ScapyDeauth.is_available = classmethod(lambda cls: False)
        native_deauth.is_available = lambda: False

        # clear cached availability flags
        # if wifite already cached true before patch runs
        # overwrite cache to false
        from wifite.tools.aireplay import Aireplay

        Aireplay._native_deauth_available = False

        try:
            from wifite.tools.aireplay import ContinuousDeauth

            ContinuousDeauth._native_available = False
        except ImportError:
            pass

        return True

    except Exception:
        return False