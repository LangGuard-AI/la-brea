package core

import (
	"context"
	"errors"
	"net"
	"net/http"
)

var ErrEgress = errors.New("labrea: outbound connections are disabled")

func refuse(context.Context, string, string) (net.Conn, error) { return nil, ErrEgress }

// BlockEgress makes the process's default dialer and resolver refuse everything.
// Defence in depth only: the host firewall (deploy/nftables.conf) is the real control.
func BlockEgress() {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: refuse}
	http.DefaultTransport = &http.Transport{DialContext: refuse}
	http.DefaultClient = &http.Client{Transport: http.DefaultTransport}
}
