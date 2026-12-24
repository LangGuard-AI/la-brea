# CVE-2026-123903 recordings (vmdir SASL SRP failed-bind token plant)

vCenter itself cannot run here, so nothing in this folder is a capture from a real vCenter. What is real and
what is composed:

| File | What | Real? |
|---|---|---|
| `01-cyrus-sasl-2.1.28-srp-plugin-runs.txt` | The real cyrus-sasl 2.1.28 SRP server plug-in (`plugins/srp.c`, built from the `cyrus-sasl-2.1.28` tag with `--enable-srp`) driven exactly as vmdir drives it: `sasl_server_new("ldap", NULL...)`, vmdir's `gSASLSecurityProps` (min_ssf 1, max_ssf 1024, maxbufsize 0xfffff, NOPLAINTEXT\|NOANONYMOUS), `srp_mda: sha1` (lightwave `vmdir/config/saslvmdird.conf`). Five cases: the nuclei template's exact blobs, the dinosn PoC's `plant()`, the Hann1bl3L3ct3r check, a correct-password control, an unknown principal. Each shows the client blob, the server's step-1 blob (hex), the step-2 result code and `sasl_errdetail`, and `SASL_USERNAME` after the failure. | Real plug-in output. Not vmdir's own build of cyrus-sasl, and the verifier came from a plaintext test password (random salt per run); vmdir stores a precomputed `vmwSRPSecret`, so on vCenter the salt for one principal is the same on every connection. |
| `02-vmdir-ldap-responses-liblber-der.hex.txt` | LDAP BindResponse / SearchResultEntry / SearchResultDone PDUs encoded by OpenLDAP liblber 2.6 in DER mode with vmdir's own `ber_printf` format strings (lightwave `vmdir/server/ldap-head/result.c`: `{it{ess` + `tO` + `N}N}` for SASL replies, `{it{essN}` + `N}` for results). Diagnostic texts come from lightwave `_VmDirSASLBind` (`"(%u)(%s)"`, `"SASL step failed."` / `"SASL start failed."`). | Composed: real encoder, vmdir's formats, real plug-in blob. vCenter 8/9 vmdir is closed source and may differ (messages especially). |
| `03-nuclei-flow-vulnerable.ldap.txt` | The full nuclei exchange on 389 as a vulnerable vmdir would answer, byte for byte, annotated. Both nuclei matchers hold. | Composed (see 01, 02). The Administrators entry lists the members `directory.ldif` has; when svc-vcbackup was added, internal/vmdir's encoder wrote the entry again (DER, same formats). |
| `04-nuclei-flow-patched.ldap.txt` | Same exchange, as a fixed vmdir would answer (search returns success with no entries). | Composed, behaviour from the PoC README, not seen. |
| `05-unknown-principal.ldap.txt` | Claim of a UPN that does not exist: step 1 fails, nothing planted. | Composed. |

Harness sources (no network; nothing listens): `../lab/harness/srp_server.c` (drives the plug-in from stdin),
`../lab/harness/drive.py` (client blobs), `../lab/harness/vmdir_ber.c` (liblber encoder). The plug-in is under
`../lab/inst`. No process was left running; no socket was ever opened.

Key observed facts:

- Step-1 server blob: `u32 len | 0x00 | mpi N (256 bytes, RFC 5054 2048-bit group, starts ac6bdb41) | mpi g=02 | os salt (16) | mpi B (256) | utf8 L`.
  With vmdir's secprops, L is
  `mda=SHA-1,replay_detection,integrity=HMAC-SHA-1,integrity=HMAC-RIPEMD-160,integrity=HMAC-MD5,confidentiality=DES,confidentiality=3DES,confidentiality=AES,confidentiality=Blowfish,confidentiality=CAST-128,maxbuffersize=1048575,mandatory=replay_detection,mandatory=integrity`
  (815-byte blob). Without secprops the plug-in offers only `mda=SHA-1` (552 bytes); nuclei's first matcher (`integrity`) depends on the former.
  The cipher list depends on the OpenSSL the plug-in was built with: vmdir's may differ.
- Every PoC shape (nuclei A=2 and zero M1; dinosn zero M1 with full options; Hann random M1) ends in SASL -13
  `client evidence does not match what we calculated. Probably a password error`, i.e. LDAP 49, and
  `SASL_USERNAME` is the claimed UPN. That is exactly the state vmdir's buggy error path consumes.
- A=2 is accepted by the plug-in (only A <= 0 is refused), so the nuclei template does reach the vulnerable path.
- Unknown principal: `sasl_server_start` returns -20 (user not found) at step 1; no plant.
- Note on dinosn's `srp_cyrus.py`: its u = H(mpi(A)||mpi(B)) includes length prefixes; the real plug-in hashes raw
  bytes (MakeHash `%m`). It does not matter for the exploit (M1 is wrong on purpose) but its "correct password" path would fail.
