# Third-Party Notices

## WhatsMyName Dataset
- File: `tools/wmn-data.json`
- Source: [WebBreacher/WhatsMyName](https://github.com/WebBreacher/WhatsMyName)
- License: Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)
- Link: https://creativecommons.org/licenses/by-sa/4.0/

This dataset is distributed under its own license (CC BY-SA 4.0).
The MIT License of the Sword project does not replace or override the license of this dataset.

## Linux edition additions
Python dependencies: Rich (MIT), aiohttp (Apache-2.0). Sword only *invokes* external programs (nmap, curl, whois, dig, iw,
nmcli, sqlmap, ffuf, WhatWeb, ExifTool, Kismet, ...) as separate processes and does not bundle them; each keeps its own
license - verify upstream terms before redistributing them.
