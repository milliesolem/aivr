package clashapi

// This file is the test harness: it provides a minimal stand-in for the
// sing-box clashapi.Server so that the vendored, verbatim
// experimental/clashapi/server_resources.go can be compiled and driven.
//
// Only the fields referenced by server_resources.go are present. Nothing in
// the extraction logic (downloadZIP / downloadZIPEntry / zipIsInSingleDirectory)
// is modified or stubbed -- the exploit path runs the real sing-box code.

import (
	"context"
	"io"

	"singzipline/adapter"
)

type Server struct {
	ctx                      context.Context
	externalUI               string
	externalUIDownloadURL    string
	externalUIDownloadDetour string
	outbound                 outboundManager
	logger                   logger
}

type outboundManager struct{}

func (outboundManager) Outbound(tag string) (adapter.Outbound, bool) { return nil, false }
func (outboundManager) Default() adapter.Outbound                    { return nil }

type logger struct{}

func (logger) Info(args ...any)  {}
func (logger) Error(args ...any) {}

// RunExploit drives the real downloadZIP extraction path against an
// attacker-controlled ZIP stream, with output playing the role of the
// configured external_ui directory.
func RunExploit(body io.Reader, output string) error {
	s := &Server{ctx: context.Background()}
	return s.downloadZIP(body, output)
}
