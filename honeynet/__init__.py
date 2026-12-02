"""LLM steps that sit on top of the Suricata, Cowrie and PCAP analysis scripts."""

import os as _os
import sys as _sys

if _sys.platform == "win32":
    # nfstream's _lib_engine.pyd links against wpcap.dll. When Npcap was installed
    # without admin rights, wpcap.dll only exists in the Npcap subfolder, which is not
    # on the DLL search path. Registering it here (package import) also covers the
    # worker processes, because multiprocessing re-imports the main module in each.
    _npcap = _os.path.join(_os.environ.get("WINDIR", r"C:\Windows"), "System32", "Npcap")
    if _os.path.isdir(_npcap):
        _os.add_dll_directory(_npcap)
