# Changelog

## Unreleased - Linux edition (beta, branch feature/linux-port)
- Platform abstraction (Termux / Linux), XDG paths, `xdg-open`, `installers/install-linux.sh`, `run.sh`.
- Hardened executor (argv only, timeouts, output caps, process-group cleanup), strict validators, credential redaction,
  atomic owner-only files, loopback-only report server with CSP, per-command sudo, safe terminal output.
- Wireless (Linux): interfaces, scan, connection, trusted APs, rogue-AP/evil-twin indicators, watch mode, optional Kismet log import.
- Network/Web/OSINT/Forensics/Crypto/Custom/Reports/Settings ported; new: UDP scan, scan profiles, DNS records, TLS details, themes, logging.
- Fixed from the original: raw markup tags printed in several menus, `nmap -A` failing without root, ignored 'auto-detect' subnet,
  no way to switch language back to English, XOR key errors, unbounded command output.
- Termux behaviour is preserved (see docs); the Termux installer only gained a "not on Termux" guard.
