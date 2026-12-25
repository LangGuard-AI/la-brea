# La Brea: one static binary on distroless, running as a non-root user with no shell in the image.
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go build -trimpath -ldflags="-s -w" -o /out/labrea ./cmd/labrea && mkdir -p /out/state

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/labrea /app/labrea
COPY personas /app/personas
COPY plugins /app/plugins
COPY testdata/replay /app/testdata/replay
COPY LICENSE THIRD_PARTY_NOTICES.md /app/
COPY LICENSES /app/LICENSES
# state volume: telemetry spool and engine crash inputs; owned by nonroot so a fresh volume is writable
COPY --from=build --chown=65532:65532 /out/state /var/lib/labrea
USER nonroot:nonroot
# web, SSH, RDP, DNS, a node API and a Vite dev server, and vCenter's web client
# (-plugin-listen rules=:3000,vite=:5173,vcenter=:443): what a company commonly leaves open to the internet.
# Publish a subset, and vary it between deployments (deploy/ec2.md, Ports: the public pool)
EXPOSE 8080 22 3389 53 53/udp 3000 5173 443
# optional: LABREA_DOMAIN_TLD (-domain-tld) and LABREA_DNS_ZONE (-dns-zone), read when the flag is unset
ENTRYPOINT ["/app/labrea"]
CMD ["-listen", ":8080"]
