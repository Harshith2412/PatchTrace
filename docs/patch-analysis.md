# Upstream patch analysis

Each case record stores the vendor version bounds, introduction and correction references, prerequisites, expected behavior, and compatibility notes. Distribution backports require separate package provenance.

| Case | Affected upstream releases | First fixed release |
| --- | --- | --- |
| CVE-2024-2004 | 7.85.0–8.6.0 | 8.7.0 |
| CVE-2023-46219 | 7.84.0–8.4.0 | 8.5.0 |
| CVE-2024-2466 | 8.5.0–8.6.0 with mbedTLS | 8.7.0 |

## CVE-2024-2004

In `lib/setopt.c`, `Curl_vsetopt` previously wrote a parser result into a temporary protocol mask. Returning on a policy error could leave the active defaults intact. The correction has `protocol2num` clear the output before early returns and write directly to the active policy mask. Callers should treat a policy error as an unsuccessful configuration and handle it before continuing. [curl advisory](https://curl.se/docs/CVE-2024-2004.html) · [upstream diff](https://github.com/curl/curl/commit/17d302e56221)

## CVE-2023-46219

In `lib/fopen.c`, `Curl_fopen` originally derived its temporary filename by extending the destination filename. Persistent HSTS writes near a filesystem's basename length limit could lose existing state. The correction derives the directory with `dirslash` and creates a short random temporary basename in that directory. Directory permissions and filesystem limits still apply. [curl advisory](https://curl.se/docs/CVE-2023-46219.html) · [upstream diff](https://github.com/curl/curl/commit/73b65e94f3531179de45)

## CVE-2024-2466

In `lib/vtls/mbedtls.c`, `mbed_connect_step1` gated the TLS verification name on presence of SNI. The patch passes the peer hostname to mbedTLS when SNI is absent, restoring name configuration for IP-literal connections. Some mbedTLS versions will reject these connections after correction because they lack IP identity checking support. The experiment's OpenSSL tests exercise general X.509 validation. The mbedTLS behavior remains unverified locally. [curl advisory](https://curl.se/docs/CVE-2024-2466.html) · [upstream diff](https://github.com/curl/curl/commit/3d0fd382a29b95561b90b7ea3e7e)
