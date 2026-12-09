package verifier

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"
)

// dialContext connects to addr either directly or via an optional SOCKS5 proxy.
func dialContext(ctx context.Context, addr string, proxyURL string, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	if proxyURL == "" {
		return dialer.DialContext(ctx, "tcp", addr)
	}
	return dialSOCKS5(ctx, dialer, proxyURL, addr)
}

// dialSOCKS5 implements a minimal RFC 1928/1929 SOCKS5 TCP client using only the Go stdlib.
func dialSOCKS5(ctx context.Context, dialer *net.Dialer, rawProxyURL, targetAddr string) (net.Conn, error) {
	u, err := url.Parse(rawProxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	if u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return nil, fmt.Errorf("unsupported proxy scheme %q (use socks5:// or socks5h://)", u.Scheme)
	}

	proxyHost := u.Host
	if _, _, splitErr := net.SplitHostPort(proxyHost); splitErr != nil {
		proxyHost = net.JoinHostPort(proxyHost, "1080")
	}

	conn, err := dialer.DialContext(ctx, "tcp", proxyHost)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial proxy %s: %w", proxyHost, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var user, pass string
	hasAuth := false
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
		hasAuth = user != "" || pass != ""
	}

	// 1. Method negotiation
	if hasAuth {
		_, err = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	} else {
		_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	if err != nil {
		conn.Close()
		return nil, err
	}

	resp := make([]byte, 2)
	if _, err = io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, err
	}
	if resp[0] != 0x05 {
		conn.Close()
		return nil, errors.New("socks5: invalid protocol version")
	}

	// 2. Optional username/password auth (RFC 1929)
	switch resp[1] {
	case 0x00:
		// No auth required
	case 0x02:
		if !hasAuth {
			conn.Close()
			return nil, errors.New("socks5: proxy requires authentication")
		}
		if len(user) > 255 || len(pass) > 255 {
			conn.Close()
			return nil, errors.New("socks5: username/password too long")
		}
		authBuf := make([]byte, 0, 3+len(user)+len(pass))
		authBuf = append(authBuf, 0x01, byte(len(user)))
		authBuf = append(authBuf, []byte(user)...)
		authBuf = append(authBuf, byte(len(pass)))
		authBuf = append(authBuf, []byte(pass)...)
		if _, err = conn.Write(authBuf); err != nil {
			conn.Close()
			return nil, err
		}
		authResp := make([]byte, 2)
		if _, err = io.ReadFull(conn, authResp); err != nil {
			conn.Close()
			return nil, err
		}
		if authResp[1] != 0x00 {
			conn.Close()
			return nil, errors.New("socks5: authentication failed")
		}
	default:
		conn.Close()
		return nil, fmt.Errorf("socks5: unsupported auth method 0x%02x", resp[1])
	}

	// 3. CONNECT request
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		conn.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		conn.Close()
		return nil, fmt.Errorf("socks5: invalid target port %q", portStr)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			conn.Close()
			return nil, errors.New("socks5: target hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	req = append(req, portBytes...)

	if _, err = conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}

	hdr := make([]byte, 4)
	if _, err = io.ReadFull(conn, hdr); err != nil {
		conn.Close()
		return nil, err
	}
	if hdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5: connect failed with code 0x%02x", hdr[1])
	}

	// Drain bound address
	var skipLen int
	switch hdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		lenByte := make([]byte, 1)
		if _, err = io.ReadFull(conn, lenByte); err != nil {
			conn.Close()
			return nil, err
		}
		skipLen = int(lenByte[0]) + 2
	default:
		conn.Close()
		return nil, fmt.Errorf("socks5: unexpected address type 0x%02x", hdr[3])
	}
	if _, err = io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
