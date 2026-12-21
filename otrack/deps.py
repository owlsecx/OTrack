

#!/usr/bin/env python3
# ================================================================
#  Tool      : OTrack — Defensive Network Diagnostics Suite
#  Category  : ORecon / Network Intelligence
#  Purpose   : Advanced network reconnaissance and diagnostics
#              for systems you own or are authorized to test.
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : v1.0
#  Year      : 2026
# ================================================================
#
#  Requires  : Python 3.8+  (zero required pip packages)
#  Optional  : pip install requests   (faster public-IP lookup)
#
#  DEFENSIVE USE ON AUTHORISED SYSTEMS ONLY
#
# ================================================================

import os
import re
import sys
import ssl
import json
import time
import socket
import struct
import platform
import textwrap
import http.client
import subprocess
import ipaddress
import urllib.parse
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import urllib.request as _urllib
    HAVE_URLLIB = True
except ImportError:
    HAVE_URLLIB = False

try:
    import requests as _req
    HAVE_REQUESTS = True
except ImportError:
    HAVE_REQUESTS = False
    _req = None
