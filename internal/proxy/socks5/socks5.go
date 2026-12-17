// Package socks5 implements the SOCKS5 proxy. It serves the CONNECT, BIND and
// UDP ASSOCIATE commands; a CONNECT desyncs the client's TLS Client Hello
// before relaying the connection.
package socks5

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

type Proxy struct {
	logger     zerolog.Logger
	listenAddr net.TCPAddr

	listener *net.TCPListener
	conns    proxy.ConnTracker
	// done is closed once the proxy started by Start has shut down. It is
	// nil before Start succeeds.
	done                chan struct{}
	connectHandler      *ConnectHandler
	bindHandler         *BindHandler
	udpAssociateHandler *UdpAssociateHandler
	// requestTimeout bounds the wait for the greeting and the request of
	// a connection. Zero means no bound.
	requestTimeout time.Duration
}

func NewProxy(
	logger zerolog.Logger,
	connectHandler *ConnectHandler,
	bindHandler *BindHandler,
	udpAssociateHandler *UdpAssociateHandler,
	listenAddr net.TCPAddr,
	requestTimeout time.Duration,
) *Proxy {
	return &Proxy{
		logger:              logger,
		listenAddr:          listenAddr,
		connectHandler:      connectHandler,
		bindHandler:         bindHandler,
		udpAssociateHandler: udpAssociateHandler,
		requestTimeout:      requestTimeout,
	}
}

// Start binds the listening socket and handles connections in the
// background until ctx is cancelled; Wait returns once they are done.
func (p *Proxy) Start(ctx context.Context) error {
	listener, err := net.ListenTCP("tcp", &p.listenAddr)
	if err != nil {
		return fmt.Errorf(
			"error creating listener on %s: %w",
			p.listenAddr.String(),
			err,
		)
	}
	p.listener = listener
	p.done = make(chan struct{})

	go func() {
		defer close(p.done)
		proxy.ServeTCP(ctx, p.logger, p.listener, &p.conns, p.handleConnection)
	}()

	return nil
}

// Wait blocks until the proxy started by Start has shut down, and returns
// nil on a normal stop. It returns at once if Start was not called or
// failed.
func (p *Proxy) Wait() error {
	if p.done == nil {
		return nil
	}
	<-p.done

	return nil
}

// Addr returns the address the proxy was configured to listen on.
func (p *Proxy) Addr() string {
	return p.listenAddr.String()
}

// StartedConns returns how many accepted connections the proxy has started
// handling. It only grows.
func (p *Proxy) StartedConns() uint64 {
	return p.conns.Started()
}

func (p *Proxy) handleConnection(ctx context.Context, conn net.Conn) {
	logger := logging.WithLocalScope(ctx, p.logger, "socks5")

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer netutil.CloseConns(conn)

	// A client that sends nothing, or speaks another protocol, would
	// otherwise hold the connection until it gives up.
	if p.requestTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(p.requestTimeout))
	}

	// 1. Negotiation Phase
	if err := p.negotiate(logger, conn); err != nil {
		logger.Debug().Err(err).Msg("negotiation failed")
		return
	}

	// 2. Request Phase
	req, err := proto.ReadSocks5Request(conn)
	if err != nil {
		// The server closes conn and cancels ctx when it shuts down.
		shutdown := ctx.Err() != nil || errors.Is(err, net.ErrClosed)
		switch {
		case err == io.EOF || shutdown:
		case errors.Is(err, os.ErrDeadlineExceeded):
			logger.Debug().Err(err).Msg("no request in time")
		case errors.Is(err, proto.ErrSOCKS5AddrType):
			// RFC 1928 answers an unknown address type with X'08'.
			logger.Warn().Err(err).Msg("failed to read request")
			_ = proto.SOCKS5AddrNotSupportedResponse().Write(conn)
		default:
			logger.Warn().Err(err).Msg("failed to read request")
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	logger.Debug().
		Uint8("cmd", req.Cmd).
		Int("port", req.Port).
		Str("fqdn", req.FQDN).
		Str("ip", req.IP.String()).
		Msg("new request")

	switch req.Cmd {
	case proto.SOCKS5CmdConnect:
		if err = p.connectHandler.Handle(ctx, conn, req); err != nil {
			// The handler logs its errors, but for a blocked connection.
			if errors.Is(err, netutil.ErrBlocked) {
				logger.Warn().Err(err).Msg("error handling request")
			}
			return
		}

	case proto.SOCKS5CmdBind:
		// Bind command usually implies user wants the server to listen.
		// Destination address in request is usually zero or the IP of the client,
		// but SOCKS5 spec says "DST.ADDR and DST.PORT fields of the BIND request contains
		// the address and port of the party the client expects to connect to the application server."
		// For our basic BindHandler, we might not strictly validate this yet.
		if err = p.bindHandler.Handle(ctx, conn, req); err != nil {
			return
		}

	case proto.SOCKS5CmdUDPAssociate:
		// UDP Associate usually doesn't have destination info in the request
		if err = p.udpAssociateHandler.Handle(ctx, conn, req); err != nil {
			logger.Error().Err(err).Msg("failed to handle udp_associate")
			return
		}
	default:
		err = proto.SOCKS5CommandNotSupportedResponse().Write(conn)
		logger.Warn().Uint8("cmd", req.Cmd).Msg("unsupported command")
	}

	if err == nil {
		return
	}

	logger.Error().Err(err).Msg("failed to handle")
}

func (p *Proxy) negotiate(logger zerolog.Logger, conn net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}

	if header[0] != proto.SOCKSVersion {
		// Check if the first byte is 'C'(67), and the second byte is 'O'(79)
		// indicating a potential HTTP CONNECT method
		if len(header) > 1 && header[0] == 67 && header[1] == 79 {
			// Reconstruct the stream using the already read header and the remaining connection
			// This allows http.ReadRequest to parse the full request line including the method
			mr := io.MultiReader(bytes.NewReader(header), conn)
			bufReader := bufio.NewReader(mr)

			// Parse the HTTP request headers without waiting for EOF
			// ReadRequest reads only the header section and stops
			req, err := http.ReadRequest(bufReader)
			if err != nil {
				return fmt.Errorf("invalid request(unknown): %w", err)
			}

			// req.Host contains the target domain (e.g., "google.com:443")
			return fmt.Errorf("invalid request: http connect to %s", req.Host)
		}

		return fmt.Errorf("invalid version: %d", header[0])
	}

	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	// Respond: Version 5, Method NoAuth(0)
	_, err := conn.Write([]byte{proto.SOCKSVersion, proto.SOCKS5AuthNone})
	return err
}
