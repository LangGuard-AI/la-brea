# Test fixtures (test only)

These keys and certificates are for the test suite only. They are public. Never use them for a real
seep endpoint.

All are ECDSA P-256, valid for 10 years, with the SAN `IP:127.0.0.1`.

| File | What it is |
|---|---|
| `site3.key`, `site3.crt` | the seep endpoint of site `acme-www`, generation 3 (self-signed) |
| `site4.key`, `site4.crt` | generation 4, another key and CN (a rotation) |
| `other.key`, `other.crt` | CN `acme-www@3` with another key: the "wrong key" case |
| `ca.key`, `ca.crt` | a test CA |
| `casigned.crt` | the generation 3 key in a certificate that the test CA signed |

The tests read the shared Seep-Auth vectors from `internal/core/testdata/seep-v1-vectors.json` at
the repository root. They do not copy them.
