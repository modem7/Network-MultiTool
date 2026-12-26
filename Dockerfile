# syntax=docker/dockerfile:1

# "why", cross-compiled on the build machine for each platform.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH TARGETVARIANT VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOARM="${TARGETVARIANT#v}" \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /out/why ./cmd/why
# The licences of Go and of every module compiled into it.
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
RUN GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOARM="${TARGETVARIANT#v}" \
    go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/why | sort -u \
    | while read -r module dir; do \
        mkdir -p "/out/licenses/$module" && cp "$dir"/LICENSE* "/out/licenses/$module/" || exit 1; \
    done \
    && mkdir -p /out/licenses/go && cp "$(go env GOROOT)/LICENSE" /out/licenses/go/

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS minimal

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="network-multitool" \
      org.opencontainers.image.description="Network troubleshooting tools in one image" \
      org.opencontainers.image.source="https://github.com/modem7/Network-MultiTool" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# The certificate is a public test fixture: never trust it for anything real.
RUN apk upgrade --no-cache \
    && apk add --no-cache \
        bash bind-tools busybox-extras curl iproute2 iputils jq mtr net-tools nginx \
        openssh-client openssl perl-net-telnet procps rsync tcpdump tcptraceroute wget \
    && mkdir -p /certs /docker \
    && chmod 700 /certs \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -keyout /certs/server.key -out /certs/server.crt -subj '/CN=localhost'

COPY nginx.conf /etc/nginx/nginx.conf
COPY index.html /usr/share/nginx/html/index.html
COPY --chmod=755 entrypoint.sh /docker/entrypoint.sh
# The old alpine-extra image used this path.
RUN ln -s /docker/entrypoint.sh /docker-entrypoint.sh

EXPOSE 80 443 1180 11443

ENTRYPOINT ["/docker/entrypoint.sh"]
CMD ["/usr/sbin/nginx", "-g", "daemon off;"]

FROM minimal AS extra

RUN apk add --no-cache \
        apache2-utils ethtool git iperf3 lftp mysql-client netcat-openbsd net-snmp-tools \
        nmap nmap-scripts postgresql-client samba-client socat tshark

FROM extra AS full

RUN apk add --no-cache \
        arp-scan avahi-tools chrony conntrack-tools dhcping fping httpie iftop ipset iptables ldns-tools \
        lsof mdns-scan mosquitto-clients ndisc6 nethogs ngrep nftables nmap-nping openldap-clients \
        step-cli strace websocat wireguard-tools-wg

COPY --from=build /out/why /usr/bin/why
COPY --from=build /out/licenses /usr/share/licenses/why
