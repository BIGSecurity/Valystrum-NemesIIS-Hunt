# Sources and how they are checked

This page lists every source behind the indicators and checks in this repository, how each
one is used, and the rules for trusting it. Nothing here was taken from memory or from a
single summary: each page or file was downloaded and compared with the script.

**Last verified: 2026-12-11** (version 1.1.3; Rapid7 re-checked after its 2026-12-11 update; Sophos IoC CSV added). Indicators change quickly. Check the vendor
pages below for newer ones, and see [CONTRIBUTING.md](../CONTRIBUTING.md) to add them.

## Trust rules

1. **Patch data comes from Microsoft only.** KB numbers and fixed builds are from the MSRC
   update guide, not from vendor blogs. Where a vendor blog disagrees with MSRC, MSRC wins.
2. **IPs, domains and hashes come only from first-hand vendor lists**: reports from a vendor
   that saw the activity or ran the malware. Every entry in
   [IOCS.md](IOCS.md) names its source.
3. **Behaviour checks need a vendor that observed or reproduced them.** A check backed by one
   vendor only is reported as **Medium**, not High.
4. **Not used:** honeypot or scanner address lists, unvalidated lists the vendor itself calls
   short-lived, and domains of researchers or legitimate services (for example `watchtowr.com`
   is in Huntress's CSV, but it would only cause false positives).
5. **Disagreements stay visible.** They are listed below, not smoothed over.

## Primary source

| Source | Used for |
|---|---|
| [Microsoft MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) (read through the update guide API, revision 2.1 of 2026-12-09) | CVSS 9.8, CWE-94, **Exploited: Yes** since 2026-12-09, the full list of fix KBs and fixed `System.Web.dll` builds (21 product rows), that .NET 5+ / .NET Core are not affected, that Windows Server 2012 / 2012 R2 have no listed fix, and that Microsoft lists no workaround |

## First-hand vendor sources (indicators)

| Source | Used for |
|---|---|
| [Field Effect: Mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748) (updated 2026-12-10) | Original hashes, IPs, domains, command lines, web shell names, persistence; guidance that IIS logs can show Unicode as `?`, drop cookieless segments and record spaces as `+`; the warning that an installed update still runs the old `System.Web.dll` until restart |
| [Rapid7: NemesIIS technical analysis](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/) (2026-12-09, updated 2026-12-11) | Exploitation source IPs (20 after the 2026-12-11 update), Cobalt Strike C2 and loader hash, Cobalt Strike URIs, the machine-key command lines |
| [Huntress: Exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) (updated 2026-12-10) and its [IOC CSV on GitHub](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv) | Miner, loader and web shell hosts and hashes; `_vti_<6hex>.aspx` web shells; `MicrosoftEdgeUpdateTask<4hex>` persistence; machine-key discovery commands; the in-memory `m15.dll` module; generated-source markers of the public PoC |
| [Sophos X-Ops: NemesIIS exploitation targets ASP.NET machine keys](https://sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys) (2026-12-09, updated 2026-12-10) and its [IoC CSV](https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv) | 33 payload / staging host IPs marked "From Sophos telemetry" and one SHA-256 (`winhost.exe`), read from the original CSV (about 150 rows). The CSV is mostly SHA-1 hashes and URLs, so only the IPs and the one SHA-256 are used |
| [Acronis TRU: NemesIIS campaign advisory (PDF)](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42) and [blog](https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/) (2026-12-10) | Extra hashes and C2/payload hosts, the hidden `svc_iis*` administrator, Defender exclusions for `C:\ProgramData\netsvc`, the second-wave and password-stealer indicators |

## Corroborating sources (behaviour, context)

| Source | Used for |
|---|---|
| [Kaseya](https://www.kaseya.com/blog/nemes-iis-cve-2026-142748-active-exploitation-of-iis-servers-running-asp-net/) | `health.aspx` / `svc_<6>.aspx` web shells, `ws.b64` / `pot.ps1` staging, `AutoGenKeys` clean-up |
| [Recon InfoSec](https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/) | Machine-key harvesting commands seen in the wild; confirms the fixed `System.Web.dll` builds |
| [TrustedSec](https://trustedsec.com/blog/nemesiis-detection-and-response) | The three compatibility overrides that can disable the fix; the KB table (matches MSRC); detection limits |
| [Arctic Wolf](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/) | IIS logs the decoded path; extra dropped-file names |
| [SRA](https://sra.io/blog/nemesiis-one-unauthenticated-web-request-can-run-code-on-iis-servers/) | Process lineage (`vbc.exe` to shell), IIS-module persistence advice |
| [ThreatDefence](https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting) | Cross-checks of Cobalt Strike indicators and patch steps |
| [CERT-EU 2026-024](https://www.cert.europa.eu/publications/security-advisories/2026-024/) | Hunting leads and the warning that request indicators are not validated; WAF notes |
| [Tenable FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework) | Context only (no indicators). Its "not yet exploited" line is out of date: see MSRC |
| [HawkEye](https://hawk-eye.io/2026/12/nemesiis-patching-does-not-close-this-one/), [Prophet Security](https://www.prophetsecurity.ai/blog/nemesiis) | Cross-checks of machine-key theft and patch-then-rotate advice |

## What was checked in 1.1.0

- All 7 hashes that were already in the script were found again in the Field Effect and Rapid7
  pages, and every IP listed on the Rapid7 page was already in the script. The `45.248.9.172`
  payload host is in Field Effect's table.
- The fix KBs and builds in the script were compared with the MSRC table (21 rows). The
  script now carries every row, including the Windows 10 / 11 client KBs.
- The Huntress CSV (17 hashes, 15 of them new, and 6 new hosts) and the Acronis advisory
  (5 new hashes and 7 new hosts) were read in the original files, not from summaries. The Acronis hash
  descriptions were read in the PDF's table layout to avoid mislabelling.
- Every new check carries a source in its code comment, and is listed in [IOCS.md](IOCS.md).

## Where sources disagree

| Topic | What differs | What the script does |
|---|---|---|
| Machine-key clean-up | Kaseya: delete the whole `AutoGenKeys` key. Recon: delete only the app pool's SID subkey and restart the pool. | Says to clear `AutoGenKeys` and recycle the app pools, without picking one method |
| `C:\Windows\Temp\svchost.exe` | Kaseya and Acronis: a fake `svchost.exe` carrying `nw.exe`. Huntress: a Rust miner relay run with `--bypass`. Different payloads at one path. | Flags the path, and matches every listed hash |
| Credential theft | Huntress's key takeaways say none was seen; its later updates describe machine-key and secret searches. Field Effect, Rapid7 and Recon report the key searches. | Checks for the searches, and tells you to rotate secrets |
| Windows Server 2012 / 2012 R2 | Acronis and Field Effect treat them as affected. MSRC has no rows for them and lists no fix. | Reports them as unpatchable (High) |
| Legacy path handling as a precondition | Arctic Wolf, Prophet and SRA disagree on whether it must be active. | Not used. Only the compatibility overrides TrustedSec lists are reported |
| Win11 23H2 fix KB5137286 | MSRC listed it on 2026-12-09 and no longer lists a Win11 23H2 row on 2026-12-11 (20 rows, was 21). Reason not stated. | Kept in the script: an installed KB5137286 is still a valid fix. Not used to flag anything as missing |
| Exploitation status | Tenable (2026-12-09) says Microsoft lists it as not exploited. MSRC revision 2.1 says exploited. | Follows MSRC |

## Not used, or not read

- **Could not be read by automated access:** Akamai and Qualys (both returned HTTP 403), and Blackpoint Cyber (HTTP 403 on 2026-12-11).
- **Read on 2026-12-11, no new indicators:** Searchlight (advisory and write-up), watchTowr (report and FAQ), VulnCheck and Corelight. They list no public IPs or hashes beyond lab addresses and version numbers, so nothing was added from them.
- **Not read:** GreyNoise (its live tracker is dynamic) and the Huntress Sigma and YARA gists. Where a vendor only cites them, the script does too.
- **Left out of the Sophos CSV on purpose:** SHA-1 hashes (the script matches SHA-256 only), domains and URLs on shared services (pastebin, catbox, filebin, GitHub raw, workers.dev, lhr.life, pinggy, nip.io, sslip.io, webhook.site) or that may be compromised legitimate sites, `169.254.169.254` (a cloud metadata address), and the rows with no note (`149.104.111.71` and `59.96.60.100` are already listed from other vendors, `149.104.111.81` is not marked as telemetry). The output-file markers in the Sophos blog table were read in the original text on 2026-12-11; the script already covered all of them except `nem_<8 hex>.txt`.
- **Left out on purpose:** the user agents Rapid7 added on 2026-12-11 (`NemesIIS-PoC`, `Nemesiis-cve-2026-142748-weaponized`, `NemesIIS-Killworld-Go/1.0`, `NemesIIS-Key-Go/1.0`; names of public PoC tools that attackers can change), the honeypot addresses in SRA, the scanner addresses in Recon, the
  extra source addresses in ThreatDefence that no other vendor repeats, and the response
  headers and user agents of public PoCs (they are not in IIS logs and attackers change them).

## Limits you should know about

- No malware sample was run. Indicators are as reported by the vendors above.
- How IIS writes Unicode and cookieless segments to its logs comes from Field Effect and
  Arctic Wolf. It was not reproduced on a lab server.
- The loaded-module, Temporary ASP.NET Files and IIS-module checks are best-effort. They can
  only find what still exists, and a memory-only implant leaves nothing for them to see.
- A clean report is not proof of a clean server. See the Limitations section of the
  [README](../README.md).

## Report a wrong or missing indicator

Open an issue with the *New indicator* template and link the vendor page and its date.
Corrections to this page are welcome.
