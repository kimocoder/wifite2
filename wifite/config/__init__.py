#!/usr/bin/env python
# -*- coding: utf-8 -*-

import os
import re
from ..util.color import Color
from ..tools.macchanger import Macchanger


_FALLBACK_VERSION = '3.0.0'


from ..util.logger import log_debug
def _source_version():
    """Version declared by a source checkout containing this package.

    Running from a clone puts the repository root on sys.path, where a stale
    ``wifite2.egg-info`` can shadow the installed distribution's metadata.
    The checkout's ``pyproject.toml`` is the source of truth in that case.
    """
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    pyproject = os.path.join(root, 'pyproject.toml')
    try:
        with open(pyproject, encoding='utf-8') as handle:
            text = handle.read()
    except OSError:
        return None

    project = re.search(r'^\[project\][^\n]*\n(.*?)(?=^\[|\Z)',
                        text, re.M | re.S)
    if not project:
        return None
    section = project.group(1)
    if not re.search(r'^name\s*=\s*["\']wifite2["\']', section, re.M):
        return None
    match = re.search(r'^version\s*=\s*["\']([^"\']+)["\']', section, re.M)
    return match.group(1) if match else None


def _get_version():
    """Version from a source checkout, else installed metadata, else fallback."""
    return _source_version() or _installed_version() or _FALLBACK_VERSION


def _installed_version():
    try:
        from importlib.metadata import version
        return version('wifite2')
    except Exception as e:
        log_debug('Configuration', f'Suppressed non-fatal error: {e}')
        return None


class Configuration:
    """ Stores configuration variables and functions for Wifite. """

    initialized = False  # Flag indicating config has been initialized
    verbose = 0
    kalidroid = False  # --kalidroid: MiniTerminal-friendly output for the Kalidroid app
    version = _get_version()

    all_bands = None
    attack_max = None
    check_handshake = None
    clients_only = None
    cracked_file = None
    crack_handshake = None
    crack_all = None
    crack_index = None
    crack_tool = None
    daemon = None
    restore_monitor_mode_on_exit = None
    dont_use_pmkid = None
    encryption_filter = None
    existing_commands = None
    five_ghz = None
    ignore_captured = None
    ignore_cracked = None
    ignore_failed = None
    failed_bssids = set()
    ignore_essids = None
    ignore_old_handshakes = None
    infinite_mode = None
    inf_wait_time = None
    interface = None
    interface_manager = None  # Per-process InterfaceManager state owner
    supervisor = None  # Per-process radio/process coordination owner
    target_timeout = None
    kill_conflicting_processes = None
    manufacturers = None
    min_power = None
    no_deauth = None
    no_wps = None
    wps_no_nullpin = None
    num_deauths = None
    pmkid_timeout = None
    print_stack_traces = None
    random_mac = None
    random_mac_vendor = None
    require_fakeauth = None
    show_cracking_command = False
    scan_time = None
    show_bssids = None
    show_cracked = None
    show_ignored = None
    tx_power = None
    update_db = None
    no_update = None  # --no-update: disable the startup auto-update check
    update = None     # --update: check GitHub and update, then exit
    db_filename = None
    show_manufacturers = None
    detect_honeypots = None
    skip_crack = None
    target_bssid = None
    target_channel = None
    target_essid = None
    temp_dir = None  # Temporary directory
    two_ghz = None
    use_bully = None
    use_reaver = None
    use_eviltwin = None
    # Evil Twin settings
    eviltwin_port = None
    eviltwin_deauth_interval = None
    eviltwin_timeout = None
    eviltwin_template = None
    eviltwin_channel = None
    eviltwin_validate_credentials = None
    # Dual interface support
    dual_interface_enabled = None
    interface_primary = None
    interface_secondary = None
    auto_assign_interfaces = None
    prefer_dual_interface = None
    use_hcxdump = None
    hcxdump_active_monitor = False
    # Session resume flags
    resume = None
    resume_latest = None
    resume_id = None
    clean_sessions = None
    use_pmkid_only = None
    # Passive PMKID capture settings
    pmkid_passive = None
    pmkid_passive_duration = None
    pmkid_passive_interval = None
    wep_attacks = None
    wep_crack_at_ivs = None
    wep_filter = None
    wep_fakeauth_time = 5
    wep_keep_ivs = None
    wep_pps = None
    wep_restart_aircrack = None
    wep_restart_stale_ivs = None
    wep_timeout = None
    wordlist = None
    wordlists = None
    wpa_attack_timeout = None
    wpa_deauth_timeout = None
    wpa_filter = None
    wpa3_filter = None
    wpa3_only = None
    owe_filter = None
    wpa3_no_downgrade = None
    wpa3_force_sae = None
    wpa3_check_dragonblood = None
    wpa3_attack_timeout = None
    dragonblood_timing = None
    dragonblood_samples = 3
    dragonblood_max_passwords = 50
    wpa_handshake_dir = None
    wpa_strip_handshake = None
    wps_fail_threshold = None
    wps_filter = None
    wps_ignore_lock = None
    wps_only = None
    wps_pin = None
    wps_pixie = None
    wps_pixie_timeout = None
    wps_timeout_threshold = None
    # TUI settings
    use_tui = None  # None = classic (default), True = force TUI, False = classic
    tui_refresh_rate = None
    tui_log_buffer_size = None
    tui_color_scheme = None
    tui_debug = None
    # WPA-SEC upload settings
    wpasec_enabled = None
    wpasec_api_key = None
    wpasec_auto_upload = None
    wpasec_url = None
    wpasec_timeout = None
    wpasec_email = None
    wpasec_remove_after_upload = None
    # Attack monitoring settings
    monitor_attacks = None
    monitor_duration = None
    monitor_log_file = None
    monitor_channel = None
    monitor_hop = None
    # System check mode
    syscheck = None

    @classmethod
    def mark_failed_bssid(cls, bssid):
        """Record a target BSSID whose attack failed during this session."""
        if not bssid:
            return
        if not isinstance(cls.failed_bssids, set):
            cls.failed_bssids = set(cls.failed_bssids) if cls.failed_bssids else set()
        cls.failed_bssids.add(bssid.upper())

    @classmethod
    def clear_failed_bssid(cls, bssid):
        """Remove a BSSID from the session's failed set (e.g. after a later success)."""
        if not bssid or not isinstance(cls.failed_bssids, set):
            return
        normalized = bssid.upper()
        cls.failed_bssids.discard(normalized)
        cls.failed_bssids.discard(bssid)

    @classmethod
    def is_failed_bssid(cls, bssid):
        """Return True when --ignore-failed is active and bssid has failed."""
        if not cls.ignore_failed or not bssid:
            return False
        normalized = bssid.upper()
        if isinstance(cls.ignore_failed, (set, list, tuple)):
            if normalized in cls.ignore_failed or any(
                isinstance(item, str) and item.upper() == normalized
                for item in cls.ignore_failed
            ):
                return True
        if cls.failed_bssids:
            if normalized in cls.failed_bssids or any(
                isinstance(item, str) and item.upper() == normalized
                for item in cls.failed_bssids
            ):
                return True
        return False

    @classmethod
    def load_manufacturers(cls):
        """Lazy-load OUI manufacturer database on first access."""
        from .manufacturers import load_manufacturers
        load_manufacturers(cls)

    @classmethod
    def initialize(cls, load_interface=True):
        """
            Sets up default initial configuration values.
            Also sets config values based on command-line arguments.
        """
        # Only initialize this class once
        if cls.initialized:
            return
        cls.initialized = True

        # Set all default values
        from .defaults import initialize_defaults
        initialize_defaults(cls)

        # Overwrite config values with arguments (if defined)
        cls.load_from_arguments()

        if load_interface:
            cls.get_monitor_mode_interface()

    @classmethod
    def get_interface_manager(cls):
        """Return the single per-process interface state owner."""
        if cls.interface_manager is None:
            from ..util.interface_manager import InterfaceManager
            cls.interface_manager = InterfaceManager()
        return cls.interface_manager

    @classmethod
    def get_supervisor(cls):
        """Return the single per-process radio/process supervisor."""
        if cls.supervisor is None:
            from ..util.supervisor import RadioProcessSupervisor
            cls.supervisor = RadioProcessSupervisor(
                interface_manager=cls.get_interface_manager()
            )
        return cls.supervisor

    @classmethod
    def hcxdumptool_owns_radio(cls):
        """True when this run's capture is handled by hcxdumptool.

        hcxdumptool randomizes the MAC itself and restores the original on
        exit, so running macchanger first is redundant and can confuse the
        restore.
        """
        return bool(
            cls.use_hcxdump or cls.pmkid_passive or cls.use_pmkid_only or
            cls.wpa3_only or cls.wpa3_force_sae or cls.wpa3_no_downgrade)

    @classmethod
    def get_monitor_mode_interface(cls):
        if cls.interface is None and cls.interface_primary:
            cls.interface = cls.interface_primary
        elif cls.interface_primary is None and cls.interface and cls.interface_secondary:
            cls.interface_primary = cls.interface

        # Snapshot interfaces before the scan tunes them. Recording state on
        # first mutation (after airodump changed channels) restores the
        # scanner's channel instead of the user's original one.
        manager = cls.get_interface_manager()
        for iface in {cls.interface, cls.interface_primary, cls.interface_secondary}:
            if iface:
                manager.claim_interface(iface)

        if cls.interface is None:
            # Interface wasn't defined, select it!
            from ..tools.airmon import Airmon
            cls.interface = Airmon.ask()
            manager.claim_interface(cls.interface)
            if cls.random_mac or cls.random_mac_vendor:
                if cls.hcxdumptool_owns_radio():
                    Color.pl('{!} {O}Skipping macchanger: hcxdumptool randomizes the MAC itself{W}')
                else:
                    Macchanger.random(full_random=not cls.random_mac_vendor)
        else:
            # -i/--interface bypasses Airmon.ask(), where monitor mode is
            # normally enabled.  Enable it here too: otherwise airodump-ng
            # is handed a managed interface and switches it to plain
            # monitor itself, which captures no frames on drivers that
            # need a proper monitor lifecycle (e.g. brcmfmac/Nexmon).
            from ..tools.airmon import Airmon
            from ..tools.iw import Iw
            Airmon.require_interface(cls.interface)
            if cls.interface_secondary:
                Airmon.require_interface(cls.interface_secondary)
            Airmon.terminate_conflicting_processes()
            iface_info = Airmon.get_iface_info(cls.interface)
            if iface_info and iface_info.driver == 'brcmfmac':
                from ..tools.nexmon import Nexmon
                if Nexmon.probe(cls.interface) is not None:
                    # Nexmon covers both states: managed gets the full
                    # lifecycle; already-monitor gets radiotap verification.
                    cls.interface = Airmon.start(cls.interface)
                    return
            if not Iw.is_monitor(cls.interface) or \
                    cls.get_interface_manager().is_usb_driver_dead(cls.interface):
                cls.interface = Airmon.start(cls.interface)
            if cls.interface_secondary and cls.interface_secondary != cls.interface:
                primary_base = Airmon.base_interface
                if not Iw.is_monitor(cls.interface_secondary) or \
                        cls.get_interface_manager().is_usb_driver_dead(cls.interface_secondary):
                    cls.interface_secondary = Airmon.start(cls.interface_secondary)
                Airmon.base_interface = primary_base
            if cls.random_mac or cls.random_mac_vendor:
                if cls.hcxdumptool_owns_radio():
                    Color.pl('{!} {O}Skipping macchanger: hcxdumptool randomizes the MAC itself{W}')
                else:
                    Macchanger.random(full_random=not cls.random_mac_vendor)

    @classmethod
    def load_from_arguments(cls):
        """ Sets configuration values based on Argument.args object """
        from ..args import Arguments

        args = Arguments(cls).args
        cls.parse_settings_args(args)
        cls.parse_wep_args(args)
        cls.parse_wpa_args(args)
        cls.parse_wps_args(args)
        cls.parse_pmkid_args(args)
        cls.parse_eviltwin_args(args)
        cls.parse_attack_monitor_args(args)
        cls.parse_dual_interface_args(args)
        cls.parse_wpasec_args(args)
        cls.parse_encryption()

        cls.parse_wep_attacks()

        cls.validate()

        # Commands
        if args.cracked:
            cls.show_cracked = True
        if args.ignored:
            cls.show_ignored = True
        if args.check_handshake:
            cls.check_handshake = args.check_handshake
        if args.crack_handshake or args.crack_all or args.crack_index:
            cls.crack_handshake = True
        if args.crack_all:
            cls.crack_all = True
        if args.crack_index:
            cls.crack_index = args.crack_index
        if args.crack_tool:
            cls.crack_tool = args.crack_tool
        if hasattr(args, 'show_cracking_command') and args.show_cracking_command:
            cls.show_cracking_command = True
        if args.update_db:
            cls.update_db = True
        if getattr(args, 'no_update', False):
            cls.no_update = True
        if getattr(args, 'update', False):
            cls.update = True
        if hasattr(args, 'syscheck') and args.syscheck:
            cls.syscheck = True

        # Session resume
        if args.resume:
            cls.resume = True
        if args.resume_latest:
            cls.resume_latest = True
        if args.resume_id:
            cls.resume_id = args.resume_id
        if args.clean_sessions:
            cls.clean_sessions = True

    @classmethod
    def validate(cls):
        from .validators import validate
        validate(cls)

    @classmethod
    def _validate_eviltwin_config(cls):
        from .validators import validate_eviltwin_config
        validate_eviltwin_config(cls)

    @classmethod
    def _validate_attack_monitor_config(cls):
        from .validators import validate_attack_monitor_config
        validate_attack_monitor_config(cls)

    @classmethod
    def _validate_wpasec_config(cls):
        from .validators import validate_wpasec_config
        validate_wpasec_config(cls)

    @staticmethod
    def _validate_interface_name(name):
        from .validators import validate_interface_name
        validate_interface_name(name)

    @classmethod
    def parse_settings_args(cls, args):
        from .parsers.settings import parse_settings_args
        parse_settings_args(cls, args)

    @classmethod
    def parse_wep_args(cls, args):
        from .parsers.wep import parse_wep_args
        parse_wep_args(cls, args)

    @classmethod
    def parse_wpa_args(cls, args):
        from .parsers.wpa import parse_wpa_args
        parse_wpa_args(cls, args)

    @classmethod
    def parse_wps_args(cls, args):
        from .parsers.wps import parse_wps_args
        parse_wps_args(cls, args)

    @classmethod
    def parse_pmkid_args(cls, args):
        from .parsers.pmkid import parse_pmkid_args
        parse_pmkid_args(cls, args)

    @classmethod
    def parse_eviltwin_args(cls, args):
        from .parsers.eviltwin import parse_eviltwin_args
        parse_eviltwin_args(cls, args)

    @classmethod
    def _display_eviltwin_interface_info(cls):
        from .parsers.eviltwin import display_eviltwin_interface_info
        display_eviltwin_interface_info(cls)

    @classmethod
    def parse_attack_monitor_args(cls, args):
        from .parsers.attack_monitor import parse_attack_monitor_args
        parse_attack_monitor_args(cls, args)

    @classmethod
    def parse_dual_interface_args(cls, args):
        from .parsers.dual_interface import parse_dual_interface_args
        parse_dual_interface_args(cls, args)

    @classmethod
    def parse_wpasec_args(cls, args):
        from .parsers.wpasec import parse_wpasec_args
        parse_wpasec_args(cls, args)

    @classmethod
    def parse_tui_args(cls, args):
        from .parsers.wpasec import parse_tui_args
        parse_tui_args(cls, args)

    @classmethod
    def parse_encryption(cls):
        from .parsers.settings import parse_encryption
        parse_encryption(cls)

    @classmethod
    def parse_wep_attacks(cls):
        from .parsers.settings import parse_wep_attacks
        parse_wep_attacks(cls)

    @classmethod
    def temp(cls, subfile=''):
        """ Creates and/or returns the temporary directory """
        if cls.temp_dir is None:
            cls.temp_dir = cls.create_temp()
        return cls.temp_dir + subfile

    @staticmethod
    def create_temp():
        """ Creates and returns a temporary directory """
        from tempfile import mkdtemp
        tmp = mkdtemp(prefix='wifite')
        if not tmp.endswith(os.sep):
            tmp += os.sep
        return tmp

    @classmethod
    def delete_temp(cls):
        """ Remove temp files and folder """
        if cls.temp_dir is None:
            return
        if os.path.exists(cls.temp_dir):
            for f in os.listdir(cls.temp_dir):
                try:
                    file_path = os.path.join(cls.temp_dir, f)
                    os.remove(file_path)
                except OSError:
                    pass  # Ignore errors during cleanup
            try:
                os.rmdir(cls.temp_dir)
            except OSError:
                pass  # Ignore errors during cleanup

    @classmethod
    def cleanup_memory(cls):
        """ Periodic memory cleanup during long operations """
        # Clear command cache periodically
        if isinstance(cls.existing_commands, dict) and len(cls.existing_commands) > 100:
            # Keep only the most recently used commands
            cls.existing_commands = dict(list(cls.existing_commands.items())[-50:])

        # Reap completed children without interrupting active attack processes
        from ..util.process import ProcessManager, Process
        ProcessManager().reap_finished()
        Process.cleanup_zombies()

        # Force garbage collection
        import gc
        gc.collect()

    @classmethod
    def prompt_restore_monitor_mode(cls):
        """Collect the interactive restore choice before threaded cleanup."""
        cls.restore_monitor_mode_on_exit = None
        if cls.daemon:
            cls.restore_monitor_mode_on_exit = True
            return
        if cls.interface is None:
            return

        from ..tools.iw import Iw
        if not Iw.is_monitor(cls.interface):
            return

        import sys
        if not sys.stdin.isatty():
            return

        from ..util.input import prompt_until_valid
        from ..tools.airmon import Airmon
        interface_label = Airmon.describe_interface(cls.interface)

        def parse_restore_choice(value):
            response = value.strip().lower()
            if response in ('y', 'yes'):
                return True
            if response in ('n', 'no'):
                return False
            raise ValueError()

        try:
            cls.restore_monitor_mode_on_exit = prompt_until_valid(
                '{?} Restore %s to managed mode? (y/n): ' % interface_label,
                parse_restore_choice,
                invalid_message='Please enter y or n.')
        except KeyboardInterrupt:
            Color.pl('')
            cls.restore_monitor_mode_on_exit = False

    @classmethod
    def exit_gracefully(cls):
        """Clean up without echoing stray Enter presses between status lines."""
        from ..util.input import suppress_terminal_echo

        with suppress_terminal_echo():
            cls._exit_gracefully()

    @classmethod
    def _exit_gracefully(cls):
        """ Deletes temp and exits with the given code """
        code = 0
        cls.delete_temp()
        Macchanger.reset_if_changed()

        from ..tools.iw import Iw
        selected_monitor_at_exit = False
        if cls.interface is not None:
            try:
                selected_monitor_at_exit = Iw.is_monitor(cls.interface)
            except Exception:
                pass
        selected_nexmon_interface = None

        # Tear down Nexmon monitor sessions first unless the user explicitly
        # chose to leave the selected monitor interface active.
        nexmon_restored = []
        if cls.restore_monitor_mode_on_exit is not False:
            try:
                from ..tools.nexmon import Nexmon
                from ..util.logger import log_info, log_debug

                if cls.interface and Nexmon.has_session(cls.interface):
                    # Nexmon restores through its own lifecycle, but use the
                    # same adapter and monitor-mode status messages.
                    from ..tools.airmon import Airmon
                    selected_nexmon_interface = cls.interface
                    Airmon.stop(cls.interface)

                nexmon_restored = Nexmon.cleanup_all()
                if nexmon_restored:
                    log_info('Config', f'Restored {len(nexmon_restored)} Nexmon interface(s)')
                    log_debug('Config', f'Nexmon restored: {nexmon_restored}')
            except Exception as e:
                from ..util.logger import log_error
                log_error('Config', f'Error during Nexmon cleanup: {e}', e)

        # Single serialized owner cleanup (interfaces + IP forwarding).
        try:
            from ..util.logger import log_info, log_debug

            if cls.interface_manager is not None:
                log_info('Config', 'Cleaning up managed interfaces')
                restored = cls.interface_manager.cleanup_all()
                log_debug('Config', f'Restored {restored} interface(s)')
        except Exception as e:
            from ..util.logger import log_error
            log_error('Config', f'Error during interface cleanup: {e}', e)

        from ..tools.airmon import Airmon
        if (selected_monitor_at_exit
                and cls.restore_monitor_mode_on_exit is not False
                and selected_nexmon_interface is None
                and cls.interface is not None
                and not Iw.is_monitor(cls.interface)):
            # The interface owner may finish the restore before Airmon.stop()
            # can report it. Show the same adapter-aware success messages.
            interface_label = Airmon.describe_interface(cls.interface)
            Color.p('{!}{W} Disabling {O}monitor{W} mode on {R}%s{W}...\n'
                    % interface_label)
            Color.pl('{+}{W} Disabled monitor mode on {G}%s{W}'
                     % interface_label)
        if cls.interface is not None:
            if Iw.is_monitor(cls.interface):
                interface_label = Airmon.describe_interface(cls.interface)
                restore_interface = bool(
                    cls.daemon or cls.restore_monitor_mode_on_exit is True)

                if restore_interface:
                    try:
                        _disabled, enabled = Airmon.stop(cls.interface)
                        iface_info = Airmon.get_iface_info(cls.interface)
                        if not (iface_info and iface_info.driver == 'icnss2'):
                            interface_to_up = (enabled or Airmon.base_interface
                                                or cls.interface)
                            Airmon.put_interface_up(interface_to_up)
                        if Iw.is_monitor(cls.interface):
                            Color.pl('{!} {O}%s is still in Monitor Mode after restore attempt{W}'
                                     % interface_label)
                    except Exception as e:
                        from ..util.logger import log_error
                        log_error('Config',
                                  f'Could not restore {cls.interface} to managed mode: {e}', e)
                        Color.pl('{!} {R}Could not restore %s to managed mode: %s{W}'
                                 % (interface_label, e))
                else:
                    Color.pl('{!} {O}Note:{W} Leaving %s in Monitor Mode!'
                             % interface_label)
                    Color.pl('{!} To disable Monitor Mode when finished: '
                             '{C}ip link set %s down && iw dev %s set type managed && ip link set %s up{W}'
                             % (cls.interface, cls.interface, cls.interface))

        if Airmon.killed_network_manager:
            Color.pl('{!} You can restart NetworkManager when finished ({C}service NetworkManager start{W})')
            # Airmon.start_network_manager()

        exit(code)

    @classmethod
    def dump(cls):
        """ (Colorful) string representation of the configuration """
        from ..util.color import Color

        max_len = 20
        for key in list(cls.__dict__.keys()):
            max_len = max(max_len, len(key))

        result = Color.s('{W}%s  Value{W}\n' % 'cls Key'.ljust(max_len))
        result += Color.s('{W}%s------------------{W}\n' % ('-' * max_len))

        for (key, val) in sorted(cls.__dict__.items()):
            if key.startswith('__') or type(val) in [classmethod, staticmethod] or val is None:
                continue
            result += Color.s('{G}%s {W} {C}%s{W}\n' % (key.ljust(max_len), val))
        return result


if __name__ == '__main__':
    Configuration.initialize(False)
    print((Configuration.dump()))
