// Minimal shim for github.com/sagernet/sing-box/adapter.
package adapter

import (
	"context"
	"crypto/x509"
	"net"

	"singzipline/metadata"
)

type Outbound interface {
	Type() string
	Tag() string
	DialContext(ctx context.Context, network string, destination metadata.Socksaddr) (net.Conn, error)
}

func RootPoolFromContext(ctx context.Context) *x509.CertPool { return nil }
