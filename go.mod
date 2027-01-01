module labrea

go 1.26.0

// Keep the runtime defaults of Go 1.24 (TLS groups and SHA-1 signatures, URL parsing, certificate
// key IDs): x/crypto v0.56 and later need Go 1.26, and moving to its defaults would change what
// La Brea shows on the wire.
godebug default=go1.24

require (
	golang.org/x/crypto v0.62.0
	golang.org/x/sys v0.51.0
	gopkg.in/yaml.v3 v3.0.1
)
