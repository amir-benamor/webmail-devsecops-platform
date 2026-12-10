# Security Policy Gate Report

- **Decision:** `BLOCK`
- **Timestamp (UTC):** `2026-12-10T13:47:38.954628+00:00`
- **Pipeline Run:** `local-baseline-20261210T144738Z`
- **Tools Executed:** semgrep, trivy-sca, trivy-image, gitleaks, owasp-zap
- **Total Findings:** 440 (Active: 440, Exempted: 0)

## Severity Breakdown (Active Findings)

| Severity | Count |
| :--- | ---: |
| CRITICAL | 2 |
| HIGH | 95 |
| MEDIUM | 183 |
| LOW | 139 |
| INFO | 21 |

## Findings Detail

| Tool | Severity | ID | Component | Status | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| trivy-sca | MEDIUM | `CVE-2024-56201` | `application/webmail/requirements.txt (jinja2@3.1.4)` | `WARNING` | jinja2: Jinja has a sandbox breakout through malicious filenames |
| trivy-sca | MEDIUM | `CVE-2024-56326` | `application/webmail/requirements.txt (jinja2@3.1.4)` | `WARNING` | jinja2: Jinja has a sandbox breakout through indirect reference to format method |
| trivy-sca | MEDIUM | `CVE-2025-27516` | `application/webmail/requirements.txt (jinja2@3.1.4)` | `WARNING` | jinja2: Jinja sandbox breakout through attr filter selecting format method |
| trivy-sca | MEDIUM | `CVE-2026-114603` | `application/webmail/requirements.txt (opentelemetry-api@1.28.2)` | `WARNING` | opentelemetry-api: opentelemetry-api: Denial of Service via regular expression backtracking in header parsing |
| trivy-sca | MEDIUM | `CVE-2026-126360` | `application/webmail/requirements.txt (opentelemetry-api@1.28.2)` | `WARNING` | opentelemetry-api: opentelemetry-api: Denial of Service via regular expression backtracking |
| trivy-sca | MEDIUM | `CVE-2025-71176` | `application/webmail/requirements.txt (pytest@8.3.4)` | `WARNING` | pytest: pytest: Denial of Service or Privilege Escalation via insecure temporary directory handling |
| trivy-sca | HIGH | `CVE-2026-24486` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `BLOCKED` | python-multipart: Python-Multipart: Arbitrary file write via path traversal vulnerability |
| trivy-sca | HIGH | `CVE-2026-42561` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `BLOCKED` | python-multipart: python-multipart: Denial of Service via excessive multipart part headers |
| trivy-sca | HIGH | `CVE-2026-53539` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `BLOCKED` | python-multipart: Python-Multipart: Denial of Service via crafted form-urlencoded bodies |
| trivy-sca | MEDIUM | `CVE-2026-40347` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `WARNING` | python-multipart: Python-Multipart: Denial of Service via crafted multipart/form-data requests |
| trivy-sca | LOW | `CVE-2026-53537` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `ALLOWED` | multipart: Python-Multipart: Information disclosure via header parsing discrepancy |
| trivy-sca | LOW | `CVE-2026-53538` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `ALLOWED` | python-multipart: Python-Multipart: Information disclosure due to parser differential in form data handling |
| trivy-sca | LOW | `CVE-2026-53540` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `ALLOWED` | python-multipart: Python-Multipart: Negative Content-Length in parse_form buffers the entire body in memory |
| trivy-image | LOW | `CVE-2011-3374` | `webmail-app:local (debian 12.15) (apt@2.6.2)` | `ALLOWED` | It was found that apt-key in apt, all versions, do not correctly valid ... |
| trivy-image | LOW | `TEMP-0841856-B18BAF` | `webmail-app:local (debian 12.15) (bash@5.2.15-2+b13)` | `ALLOWED` | [Privilege escalation possible to other user than root] |
| trivy-image | HIGH | `CVE-2026-53613` | `webmail-app:local (debian 12.15) (bsdutils@1:2.38.1-5+deb12u3)` | `BLOCKED` | util-linux: TOCTOU in the mount program via ancestor directory swap on target path |
| trivy-image | MEDIUM | `CVE-2026-13595` | `webmail-app:local (debian 12.15) (bsdutils@1:2.38.1-5+deb12u3)` | `WARNING` | util-linux: util-linux: heap use-after-free in libblkid nested partition probing |
| trivy-image | MEDIUM | `CVE-2026-27456` | `webmail-app:local (debian 12.15) (bsdutils@1:2.38.1-5+deb12u3)` | `WARNING` | util-linux: TOCTOU in the mount program when setting up loop devices |
| trivy-image | MEDIUM | `CVE-2026-3184` | `webmail-app:local (debian 12.15) (bsdutils@1:2.38.1-5+deb12u3)` | `WARNING` | util-linux: util-linux: Access control bypass due to improper hostname canonicalization |
| trivy-image | LOW | `CVE-2022-0563` | `webmail-app:local (debian 12.15) (bsdutils@1:2.38.1-5+deb12u3)` | `ALLOWED` | util-linux: partial disclosure of arbitrary files in chfn and chsh when compiled with libreadline |
| trivy-image | LOW | `CVE-2025-14104` | `webmail-app:local (debian 12.15) (bsdutils@1:2.38.1-5+deb12u3)` | `ALLOWED` | util-linux: util-linux: Heap buffer overread in setpwnam() when processing 256-byte usernames |
| trivy-image | LOW | `CVE-2026-53615` | `webmail-app:local (debian 12.15) (bsdutils@1:2.38.1-5+deb12u3)` | `ALLOWED` | util-linux: util-linux: Partition metadata compromise via integer overflow in DOS partition parser |
| trivy-image | LOW | `CVE-2016-2781` | `webmail-app:local (debian 12.15) (coreutils@9.1-1)` | `ALLOWED` | coreutils: Non-privileged session can escape to the parent session in chroot |
| trivy-image | LOW | `CVE-2017-18018` | `webmail-app:local (debian 12.15) (coreutils@9.1-1)` | `ALLOWED` | coreutils: race condition vulnerability in chown and chgrp |
| trivy-image | LOW | `CVE-2025-5278` | `webmail-app:local (debian 12.15) (coreutils@9.1-1)` | `ALLOWED` | coreutils: Heap Buffer Under-Read in GNU Coreutils sort via Key Specification |
| trivy-image | LOW | `CVE-2026-56391` | `webmail-app:local (debian 12.15) (coreutils@9.1-1)` | `ALLOWED` | coreutils: GNU coreutils uniq: Denial of Service and information disclosure via out-of-bounds read with multibyte input |
| trivy-image | LOW | `CVE-2026-56392` | `webmail-app:local (debian 12.15) (coreutils@9.1-1)` | `ALLOWED` | coreutils: GNU coreutils unexpand: Denial of Service via crafted tab stop values |
| trivy-image | LOW | `CVE-2026-102473` | `webmail-app:local (debian 12.15) (dash@0.5.12-2)` | `ALLOWED` | dash: dash: Super-polynomial backtracking in pmatch when libc fnmatch is disabled |
| trivy-image | LOW | `CVE-2026-102474` | `webmail-app:local (debian 12.15) (dash@0.5.12-2)` | `ALLOWED` | dash: dash: Heap out-of-bounds write in conv_escape via undersized Unicode escape reservation |
| trivy-image | LOW | `CVE-2026-53910` | `webmail-app:local (debian 12.15) (diffutils@1:3.8-4)` | `ALLOWED` | diffutils: heap‑based buffer overflow due to multiple signed integer overflows in line‑mapping calculations |
| trivy-image | MEDIUM | `CVE-2026-91094` | `webmail-app:local (debian 12.15) (dpkg@1.21.23)` | `WARNING` | A directory traversal bug was discovered when unpacking 3.0 (quilt) so ... |
| trivy-image | MEDIUM | `CVE-2026-102010` | `webmail-app:local (debian 12.15) (gcc-12-base@12.2.0-14+deb12u1)` | `WARNING` | gcc-toolset-15-gcc: gcc: gcc-toolset-16: gcc: Denial of Service via use-after-free in binary heap erase_if |
| trivy-image | MEDIUM | `CVE-2026-114690` | `webmail-app:local (debian 12.15) (gcc-12-base@12.2.0-14+deb12u1)` | `WARNING` | gcc: Confirmed out-of-bounds read/write in libstdc++ parallel `std |
| trivy-image | MEDIUM | `CVE-2026-114691` | `webmail-app:local (debian 12.15) (gcc-12-base@12.2.0-14+deb12u1)` | `WARNING` | gcc: Integer wrap in `std |
| trivy-image | MEDIUM | `CVE-2026-125709` | `webmail-app:local (debian 12.15) (gcc-12-base@12.2.0-14+deb12u1)` | `WARNING` | libstdc++: overflow leaves streambuf in inconsistent state on I/O error. |
| trivy-image | MEDIUM | `CVE-2026-95619` | `webmail-app:local (debian 12.15) (gcc-12-base@12.2.0-14+deb12u1)` | `WARNING` | gcc: libstdc++ integer overflow in `new` operator |
| trivy-image | LOW | `CVE-2022-27943` | `webmail-app:local (debian 12.15) (gcc-12-base@12.2.0-14+deb12u1)` | `ALLOWED` | binutils: libiberty/rust-demangle.c in GNU GCC 11.2 allows stack exhaustion in demangle_const |
| trivy-image | LOW | `CVE-2026-115456` | `webmail-app:local (debian 12.15) (gcc-12-base@12.2.0-14+deb12u1)` | `ALLOWED` | gcc: Out-of-bounds read in std::from_chars |
| trivy-image | MEDIUM | `CVE-2025-30258` | `webmail-app:local (debian 12.15) (gpgv@2.2.40-1.1+deb12u2)` | `WARNING` | gnupg: verification DoS due to a malicious subkey in the keyring |
| trivy-image | MEDIUM | `CVE-2025-68972` | `webmail-app:local (debian 12.15) (gpgv@2.2.40-1.1+deb12u2)` | `WARNING` | gnupg: GnuPG: Signature bypass via form feed character in signed messages |
| trivy-image | LOW | `CVE-2022-3219` | `webmail-app:local (debian 12.15) (gpgv@2.2.40-1.1+deb12u2)` | `ALLOWED` | gnupg: denial of service issue (resource consumption) using compressed packets |
| trivy-image | LOW | `CVE-2026-105712` | `webmail-app:local (debian 12.15) (gpgv@2.2.40-1.1+deb12u2)` | `ALLOWED` | gnupg2: gnupg: Arbitrary file overwrite via symlink traversal in gpgtar |
| trivy-image | LOW | `CVE-2026-57062` | `webmail-app:local (debian 12.15) (gpgv@2.2.40-1.1+deb12u2)` | `ALLOWED` | GnuPG: Incorrect cryptographic message parsing |
| trivy-image | HIGH | `CVE-2026-41992` | `webmail-app:local (debian 12.15) (gzip@1.12-1)` | `BLOCKED` | gzip: gzip: Information disclosure via global buffer overflow in LZH decompression |
| trivy-image | MEDIUM | `CVE-2026-41991` | `webmail-app:local (debian 12.15) (gzip@1.12-1)` | `WARNING` | gzip: gzip: Arbitrary file overwrite via insecure temporary file handling in gzexe utility |
| trivy-image | HIGH | `CVE-2026-54369` | `webmail-app:local (debian 12.15) (libacl1@2.3.1-3)` | `BLOCKED` | acl: Symlink traversal privilege escalation via libacl functions |
| trivy-image | MEDIUM | `CVE-2026-54370` | `webmail-app:local (debian 12.15) (libacl1@2.3.1-3)` | `WARNING` | acl: TOCTOU Symlink Traversal via getfacl/setfacl |
| trivy-image | LOW | `CVE-2011-3374` | `webmail-app:local (debian 12.15) (libapt-pkg6.0@2.6.2)` | `ALLOWED` | It was found that apt-key in apt, all versions, do not correctly valid ... |
| trivy-image | MEDIUM | `CVE-2026-54371` | `webmail-app:local (debian 12.15) (libattr1@1:2.5.1-4)` | `WARNING` | attr: attr: Symlink Traversal Privilege Escalation via getfattr and setfattr |
| trivy-image | HIGH | `CVE-2026-53613` | `webmail-app:local (debian 12.15) (libblkid1@2.38.1-5+deb12u3)` | `BLOCKED` | util-linux: TOCTOU in the mount program via ancestor directory swap on target path |
| trivy-image | MEDIUM | `CVE-2026-13595` | `webmail-app:local (debian 12.15) (libblkid1@2.38.1-5+deb12u3)` | `WARNING` | util-linux: util-linux: heap use-after-free in libblkid nested partition probing |
| trivy-image | MEDIUM | `CVE-2026-27456` | `webmail-app:local (debian 12.15) (libblkid1@2.38.1-5+deb12u3)` | `WARNING` | util-linux: TOCTOU in the mount program when setting up loop devices |
| trivy-image | MEDIUM | `CVE-2026-3184` | `webmail-app:local (debian 12.15) (libblkid1@2.38.1-5+deb12u3)` | `WARNING` | util-linux: util-linux: Access control bypass due to improper hostname canonicalization |
| trivy-image | LOW | `CVE-2022-0563` | `webmail-app:local (debian 12.15) (libblkid1@2.38.1-5+deb12u3)` | `ALLOWED` | util-linux: partial disclosure of arbitrary files in chfn and chsh when compiled with libreadline |
| trivy-image | LOW | `CVE-2025-14104` | `webmail-app:local (debian 12.15) (libblkid1@2.38.1-5+deb12u3)` | `ALLOWED` | util-linux: util-linux: Heap buffer overread in setpwnam() when processing 256-byte usernames |
| trivy-image | LOW | `CVE-2026-53615` | `webmail-app:local (debian 12.15) (libblkid1@2.38.1-5+deb12u3)` | `ALLOWED` | util-linux: util-linux: Partition metadata compromise via integer overflow in DOS partition parser |
| trivy-image | MEDIUM | `CVE-2026-42250` | `webmail-app:local (debian 12.15) (libbz2-1.0@1.0.8-5+b1)` | `WARNING` | bzip2: bzip2: Denial of Service in bzip2recover via a specially crafted file |
| trivy-image | HIGH | `CVE-2026-136270` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `BLOCKED` | The OUTPUT_CHARSET environment variable is not sanitized and is passed ... |
| trivy-image | MEDIUM | `CVE-2026-115819` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Memory corruption via out-of-bounds write in wide scanf functions |
| trivy-image | MEDIUM | `CVE-2026-121757` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Denial of Service via out-of-bounds read in CP949 character conversion |
| trivy-image | MEDIUM | `CVE-2026-121758` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Denial of Service via out-of-bounds read in ISO-2022-CN-EXT decoder |
| trivy-image | MEDIUM | `CVE-2026-124024` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | Converting crafted input from UCS-4 to IBM1390 or IBM1399 character en ... |
| trivy-image | MEDIUM | `CVE-2026-18374` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Heap buffer overflow via attacker-controlled fopen mode string |
| trivy-image | MEDIUM | `CVE-2026-19499` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: Buffer Overflow in strfmon right-justification padding |
| trivy-image | MEDIUM | `CVE-2026-19542` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: Fix out-of-bounds array write in tdelete |
| trivy-image | MEDIUM | `CVE-2026-5435` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Out-of-bounds write via TSIG record processing |
| trivy-image | MEDIUM | `CVE-2026-5450` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Heap Buffer Overflow in `scanf` with `%mc` format specifier and large width |
| trivy-image | MEDIUM | `CVE-2026-5928` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Information disclosure or denial of service via ungetwc function with specific wide character encodings |
| trivy-image | MEDIUM | `CVE-2026-6238` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Application crash or uninitialized memory read via crafted DNS response |
| trivy-image | MEDIUM | `CVE-2026-6368` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Process abort due to invalid memory in wordexp |
| trivy-image | MEDIUM | `CVE-2026-6791` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: Glibc: Denial of Service via stack exhaustion during tilde expansion |
| trivy-image | MEDIUM | `CVE-2026-77117` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: Non-progress DoS in SHIFT_JISX0213 -&gt |
| trivy-image | MEDIUM | `CVE-2026-80489` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: Non-progress DoS in EUC_JISX0213 -> UCS-4 conversion state |
| trivy-image | MEDIUM | `CVE-2026-84243` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Arbitrary code execution via directory traversal in LANGUAGE environment variable |
| trivy-image | MEDIUM | `CVE-2026-8674` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc DNS stub resolver: Denial of Service via long search domain in configuration |
| trivy-image | MEDIUM | `CVE-2026-86805` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Privilege escalation and arbitrary code execution via TOCTOU race condition in dynamic loader |
| trivy-image | MEDIUM | `CVE-2026-89092` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: nscd stack overflow leads to degraded DNS resolution |
| trivy-image | MEDIUM | `CVE-2026-95818` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Local attacker can cause denial of service and information disclosure via stack-based buffer overflow. |
| trivy-image | LOW | `CVE-2010-4756` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: glob implementation can cause excessive CPU and memory consumption due to crafted glob expressions |
| trivy-image | LOW | `CVE-2018-20796` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: uncontrolled recursion in function check_dst_limits_calc_pos_1 in posix/regexec.c |
| trivy-image | LOW | `CVE-2019-1010022` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: stack guard protection bypass |
| trivy-image | LOW | `CVE-2019-1010023` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: running ldd on malicious ELF leads to code execution because of wrong size computation |
| trivy-image | LOW | `CVE-2019-1010024` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: ASLR bypass using cache of thread stack and heap |
| trivy-image | LOW | `CVE-2019-1010025` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: information disclosure of heap addresses of pthread_created thread |
| trivy-image | LOW | `CVE-2019-9192` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: uncontrolled recursion in function check_dst_limits_calc_pos_1 in posix/regexec.c |
| trivy-image | LOW | `CVE-2026-100290` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: glibc: Denial of Service via memory allocation failure during regular expression processing |
| trivy-image | LOW | `CVE-2026-126765` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: glibc: Denial of Service via double free in glob functions |
| trivy-image | LOW | `CVE-2026-97399` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | glibc: glibc: Denial of Service via out-of-bounds read in strncasecmp |
| trivy-image | INFO | `CVE-2026-145112` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | The regcomp and regexec functions in the GNU C Library version 2.3 onw ... |
| trivy-image | INFO | `CVE-2026-146837` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | The catopen function in the GNU C Library version 2.0 and later accept ... |
| trivy-image | INFO | `CVE-2026-146838` | `webmail-app:local (debian 12.15) (libc-bin@2.36-9+deb12u14)` | `ALLOWED` | MB_CUR_MAX is incorrectly set to 1 for the CP1255 character set, due t ... |
| trivy-image | HIGH | `CVE-2026-136270` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `BLOCKED` | The OUTPUT_CHARSET environment variable is not sanitized and is passed ... |
| trivy-image | MEDIUM | `CVE-2026-115819` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Memory corruption via out-of-bounds write in wide scanf functions |
| trivy-image | MEDIUM | `CVE-2026-121757` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Denial of Service via out-of-bounds read in CP949 character conversion |
| trivy-image | MEDIUM | `CVE-2026-121758` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Denial of Service via out-of-bounds read in ISO-2022-CN-EXT decoder |
| trivy-image | MEDIUM | `CVE-2026-124024` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | Converting crafted input from UCS-4 to IBM1390 or IBM1399 character en ... |
| trivy-image | MEDIUM | `CVE-2026-18374` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Heap buffer overflow via attacker-controlled fopen mode string |
| trivy-image | MEDIUM | `CVE-2026-19499` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | glibc: Buffer Overflow in strfmon right-justification padding |
| trivy-image | MEDIUM | `CVE-2026-19542` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | glibc: Fix out-of-bounds array write in tdelete |
| trivy-image | MEDIUM | `CVE-2026-5435` | `webmail-app:local (debian 12.15) (libc6@2.36-9+deb12u14)` | `WARNING` | glibc: glibc: Out-of-bounds write via TSIG record processing |
