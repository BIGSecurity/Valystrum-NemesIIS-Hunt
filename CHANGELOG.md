# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-10

### Added
- Initial release of Valystrum NemesIIS Hunt for CVE-2026-142748.
- Step 1: patch status (.NET Framework version, December 2026 fix KBs, `System.Web.dll` build).
- Step 2: Windows services (7045/4697, suspicious image paths, fake `svchost.exe`, signatures, hashes).
- Step 3: persistence (IoC scheduled tasks, Run keys incl. app pool hives, Startup folder, new accounts).
- Step 4: dropped files and SHA-256 hash matching.
- Step 5: web shell detection in every IIS site path.
- Step 6: IIS and HTTPERR log patterns and attacker IPs.
- Step 7: event logs (4688, Sysmon 1/3/22, PowerShell 4104, 4663).
- Step 8: live processes, network connections, DNS cache, hosts file.
- Step 9: data exfiltration and stolen machine keys/secrets.
- CSV report; secret values are never written to it.
- IoCs from Field Effect, Rapid7 and Tenable reporting of December 9–10, 2026.
- Released as open source under the MIT License, with contribution guidelines, code of conduct,
  security policy, issue and pull request templates.
