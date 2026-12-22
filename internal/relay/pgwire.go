package relay

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

var sslRequestBytes = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

const (
	maxStartupBytes       = 16 * 1024
	minScramIterations    = 4096
	maxScramIterations    = 1_000_000
	maxHandshakeFrameSize = 128 * 1024 * 1024
)

var allowedClientParams = []string{
	"client_encoding",
	"DateStyle",
	"IntervalStyle",
	"TimeZone",
	"extra_float_digits",
	"search_path",
	"application_name",
}

type PgWireError struct {
	Code    string
	Message string
}

func (e *PgWireError) Error() string {
	return e.Message
}

func newPgWireError(code, message string) *PgWireError {
	return &PgWireError{Code: code, Message: message}
}

type clientStartup struct {
	kind     string // startup | cancel | ssl
	params   map[string]string
	raw      []byte
	consumed int
}

func parseClientStartup(buf []byte) (*clientStartup, error) {
	if len(buf) < 4 {
		return nil, nil
	}
	length := int(binary.BigEndian.Uint32(buf[:4]))
	if length < 8 || length > maxStartupBytes {
		return nil, newPgWireError("invalid_startup", "invalid PostgreSQL startup packet length")
	}
	if len(buf) < length {
		return nil, nil
	}
	raw := buf[:length]
	code := int(binary.BigEndian.Uint32(raw[4:8]))
	switch code {
	case pgSSLRequest:
		if length != 8 {
			return nil, newPgWireError("invalid_startup", "invalid SSLRequest length")
		}
		return &clientStartup{kind: "ssl", consumed: length}, nil
	case pgCancelRequest:
		if length != 16 {
			return nil, newPgWireError("invalid_startup", "invalid CancelRequest length")
		}
		copied := make([]byte, length)
		copy(copied, raw)
		return &clientStartup{kind: "cancel", raw: copied, consumed: length}, nil
	case pgProtocolV3:
		params := map[string]string{}
		offset := 8
		for offset < length {
			if raw[offset] == 0 {
				break
			}
			keyEnd := indexZero(raw, offset, length)
			if keyEnd < 0 {
				return nil, newPgWireError("invalid_startup", "malformed PostgreSQL startup parameters")
			}
			key := string(raw[offset:keyEnd])
			offset = keyEnd + 1
			valueEnd := indexZero(raw, offset, length)
			if valueEnd < 0 {
				return nil, newPgWireError("invalid_startup", "malformed PostgreSQL startup parameters")
			}
			value := string(raw[offset:valueEnd])
			offset = valueEnd + 1
			if len(key) > 0 && len(key) <= 128 && len(value) <= 2048 {
				params[key] = value
			}
		}
		return &clientStartup{kind: "startup", params: params, consumed: length}, nil
	default:
		return nil, newPgWireError("unsupported_protocol", fmt.Sprintf("unsupported PostgreSQL protocol code %d", code))
	}
}

func indexZero(buf []byte, start, end int) int {
	for i := start; i < end; i++ {
		if buf[i] == 0 {
			return i
		}
	}
	return -1
}

func buildUpstreamStartupMessage(plan *SQLPlan, clientParams map[string]string) []byte {
	var body []byte
	body = append(body, 0x00, 0x03, 0x00, 0x00)

	add := func(key, value string) {
		body = append(body, key...)
		body = append(body, 0)
		body = append(body, value...)
		body = append(body, 0)
	}

	appName := clientParams["application_name"]
	if len(appName) > 256 {
		appName = appName[:256]
	}
	if appName == "" {
		appName = "claimcheck-pg-tunnel"
	}
	add("user", plan.User)
	add("database", plan.Database)
	add("application_name", appName)
	for _, key := range allowedClientParams {
		if key == "application_name" {
			continue
		}
		value := clientParams[key]
		if value == "" || len(value) > 512 {
			continue
		}
		add(key, value)
	}
	body = append(body, 0)
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(body)+4))
	return append(header, body...)
}

func buildPgErrorResponse(severity, code, message string) []byte {
	message = strings.ReplaceAll(message, "\x00", "")
	if runes := []rune(message); len(runes) > 500 {
		message = string(runes[:500])
	}
	var cleanSeverity strings.Builder
	for _, r := range severity {
		if r >= 'A' && r <= 'Z' {
			cleanSeverity.WriteRune(r)
		}
	}
	if cleanSeverity.Len() == 0 {
		cleanSeverity.WriteString("FATAL")
	}
	sev := cleanSeverity.String()
	validCode := len(code) == 5
	if validCode {
		for _, r := range code {
			if !((r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z')) {
				validCode = false
				break
			}
		}
	}
	if !validCode {
		code = "08006"
	}
	var payload []byte
	payload = append(payload, []byte("S"+sev+"\x00")...)
	payload = append(payload, []byte("V"+sev+"\x00")...)
	payload = append(payload, []byte("C"+code+"\x00")...)
	payload = append(payload, []byte("M"+message+"\x00")...)
	payload = append(payload, 0)
	header := make([]byte, 5)
	header[0] = 'E'
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)+4))
	return append(header, payload...)
}

func buildTerminateMessage() []byte {
	return []byte{'X', 0, 0, 0, 4}
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func writeFrontendMessage(conn net.Conn, kind byte, payload []byte) error {
	header := make([]byte, 5)
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)+4))
	if err := writeAll(conn, header); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	return writeAll(conn, payload)
}

func upgradePostgresTLS(conn net.Conn, plan *SQLPlan, timeout time.Duration) (net.Conn, error) {
	if err := writeAll(conn, sslRequestBytes); err != nil {
		return nil, newPgWireError("upstream_tls_failed", SanitizeErrorMessage(err, plan.Password))
	}
	var response [1]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return nil, newPgWireError("upstream_tls_failed", SanitizeErrorMessage(err, plan.Password))
	}
	if response[0] != 'S' {
		return nil, newPgWireError("upstream_ssl_refused", "upstream server refused TLS")
	}
	tlsConfig := &tls.Config{
		InsecureSkipVerify: plan.SSLMode != "verify-full", //nolint:gosec // sslMode "require" explicitly skips verification like libpq/pg
		MinVersion:         tls.VersionTLS12,
	}
	if net.ParseIP(plan.Host) == nil {
		tlsConfig.ServerName = plan.Host
	}
	tlsConn := tls.Client(conn, tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, newPgWireError("upstream_tls_failed", SanitizeErrorMessage(err, plan.Password))
	}
	return tlsConn, nil
}

type backendFrame struct {
	kind    byte
	payload []byte
	raw     []byte
}

func readBackendFrame(reader io.Reader) (*backendFrame, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(header[1:]))
	if length < 4 || length > maxHandshakeFrameSize {
		return nil, newPgWireError("upstream_protocol_error", "invalid PostgreSQL backend message length")
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	raw := make([]byte, 0, len(header)+len(payload))
	raw = append(raw, header...)
	raw = append(raw, payload...)
	return &backendFrame{kind: header[0], payload: payload, raw: raw}, nil
}

func parseErrorFields(payload []byte) (code, message string) {
	offset := 0
	for offset < len(payload) {
		field := payload[offset]
		offset++
		if field == 0 {
			break
		}
		end := indexZero(payload, offset, len(payload))
		if end < 0 {
			break
		}
		value := string(payload[offset:end])
		offset = end + 1
		switch field {
		case 'C':
			code = value
		case 'M':
			message = value
		}
	}
	return code, message
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func xorBytes(a, b []byte) ([]byte, error) {
	if len(a) != len(b) {
		return nil, newPgWireError("scram_error", "SCRAM proof length mismatch")
	}
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out, nil
}

func saslPrep(password string) string {
	var b strings.Builder
	for _, r := range password {
		switch {
		case r == 0x00A0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200B) || r == 0x202F || r == 0x205F || r == 0x3000:
			b.WriteRune(' ')
		case r == 0x00AD || r == 0x034F || r == 0x1806 || (r >= 0x180B && r <= 0x180D) || r == 0x200C || r == 0x200D || r == 0x2060 || (r >= 0xFE00 && r <= 0xFE0F) || r == 0xFEFF:
			// mapped to nothing
		default:
			b.WriteRune(r)
		}
	}
	return norm.NFKC.String(b.String())
}

type scramState struct {
	clientNonce             string
	clientFirstBare         string
	expectedServerSignature string
}

func parseScramAttrs(message string) map[string]string {
	attrs := map[string]string{}
	for _, part := range strings.Split(message, ",") {
		eq := strings.Index(part, "=")
		if eq > 0 {
			attrs[part[:eq]] = part[eq+1:]
		}
	}
	return attrs
}

func connectUpstreamAndAuthenticate(plan *SQLPlan, clientParams map[string]string, timeout time.Duration) (net.Conn, []byte, error) {
	dialTimeout := timeout
	if dialTimeout > 5*time.Second {
		dialTimeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(plan.Host, strconv.Itoa(plan.Port)))
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, nil, newPgWireError("upstream_timeout", "upstream connection timed out")
		}
		return nil, nil, newPgWireError("upstream_error", SanitizeErrorMessage(err, plan.Password))
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	closeOnError := true
	defer func() {
		if closeOnError {
			_ = conn.Close()
		}
	}()

	if plan.SSLMode != "disable" {
		tlsConn, tlsErr := upgradePostgresTLS(conn, plan, timeout)
		if tlsErr != nil {
			return nil, nil, tlsErr
		}
		conn = tlsConn
	}

	if err := writeAll(conn, buildUpstreamStartupMessage(plan, clientParams)); err != nil {
		return nil, nil, wrapUpstreamError(err, plan.Password)
	}
	reader := bufio.NewReaderSize(conn, 8192)
	var replay []byte
	authenticated := false
	var scram *scramState

	for {
		frame, err := readBackendFrame(reader)
		if err != nil {
			return nil, nil, wrapUpstreamError(err, plan.Password)
		}
		switch frame.kind {
		case 'R':
			if len(frame.payload) < 4 {
				return nil, nil, newPgWireError("upstream_protocol_error", "invalid Authentication message")
			}
			authType := int(binary.BigEndian.Uint32(frame.payload[:4]))
			switch authType {
			case 0:
				authenticated = true
				replay = append(replay, frame.raw...)
			case 3:
				if err := writeFrontendMessage(conn, 'p', []byte(plan.Password+"\x00")); err != nil {
					return nil, nil, wrapUpstreamError(err, plan.Password)
				}
			case 5:
				if len(frame.payload) < 8 {
					return nil, nil, newPgWireError("upstream_protocol_error", "invalid MD5 auth salt")
				}
				salt := frame.payload[4:8]
				inner := md5.Sum([]byte(plan.Password + plan.User))
				outerInput := append([]byte(hex.EncodeToString(inner[:])), salt...)
				outer := md5.Sum(outerInput)
				hash := "md5" + hex.EncodeToString(outer[:])
				if err := writeFrontendMessage(conn, 'p', []byte(hash+"\x00")); err != nil {
					return nil, nil, wrapUpstreamError(err, plan.Password)
				}
			case 10:
				mechanisms := strings.Split(string(frame.payload[4:]), "\x00")
				supported := false
				for _, mechanism := range mechanisms {
					if mechanism == "SCRAM-SHA-256" {
						supported = true
						break
					}
				}
				if !supported {
					return nil, nil, newPgWireError("unsupported_auth_method", "upstream does not offer SCRAM-SHA-256")
				}
				nonceBytes := make([]byte, 18)
				if _, err := rand.Read(nonceBytes); err != nil {
					return nil, nil, newPgWireError("scram_error", "could not generate client nonce")
				}
				clientNonce := base64.StdEncoding.EncodeToString(nonceBytes)
				clientFirstBare := "n=*,r=" + clientNonce
				clientFirst := []byte("n,," + clientFirstBare)
				var payload []byte
				payload = append(payload, []byte("SCRAM-SHA-256\x00")...)
				lenBuf := make([]byte, 4)
				binary.BigEndian.PutUint32(lenBuf, uint32(len(clientFirst)))
				payload = append(payload, lenBuf...)
				payload = append(payload, clientFirst...)
				if err := writeFrontendMessage(conn, 'p', payload); err != nil {
					return nil, nil, wrapUpstreamError(err, plan.Password)
				}
				scram = &scramState{clientNonce: clientNonce, clientFirstBare: clientFirstBare}
			case 11:
				if scram == nil {
					return nil, nil, newPgWireError("scram_error", "unexpected SCRAM continue message")
				}
				serverData := string(frame.payload[4:])
				attrs := parseScramAttrs(serverData)
				saltText, iterationsText, serverNonce := attrs["s"], attrs["i"], attrs["r"]
				if saltText == "" || iterationsText == "" || serverNonce == "" {
					return nil, nil, newPgWireError("scram_error", "SCRAM server-first-message is missing attributes")
				}
				if !strings.HasPrefix(serverNonce, scram.clientNonce) || len(serverNonce) == len(scram.clientNonce) {
					return nil, nil, newPgWireError("scram_error", "SCRAM server nonce is invalid")
				}
				iterations, parseErr := strconv.Atoi(iterationsText)
				if parseErr != nil || iterations < minScramIterations || iterations > maxScramIterations {
					return nil, nil, newPgWireError("scram_error", "SCRAM iteration count is out of range")
				}
				saltBytes, decodeErr := base64.StdEncoding.DecodeString(saltText)
				if decodeErr != nil || len(saltBytes) == 0 {
					return nil, nil, newPgWireError("scram_error", "SCRAM salt is empty")
				}
				saltedPassword, deriveErr := pbkdf2.Key(sha256.New, saslPrep(plan.Password), saltBytes, iterations, 32)
				if deriveErr != nil {
					return nil, nil, newPgWireError("scram_error", "SCRAM key derivation failed")
				}
				clientKey := hmacSHA256(saltedPassword, "Client Key")
				storedKey := sha256.Sum256(clientKey)
				clientFinalWithoutProof := "c=biws,r=" + serverNonce
				authMessage := scram.clientFirstBare + "," + serverData + "," + clientFinalWithoutProof
				clientSignature := hmacSHA256(storedKey[:], authMessage)
				proof, xorErr := xorBytes(clientKey, clientSignature)
				if xorErr != nil {
					return nil, nil, xorErr
				}
				serverKey := hmacSHA256(saltedPassword, "Server Key")
				scram.expectedServerSignature = base64.StdEncoding.EncodeToString(hmacSHA256(serverKey, authMessage))
				clientFinal := clientFinalWithoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)
				if err := writeFrontendMessage(conn, 'p', []byte(clientFinal)); err != nil {
					return nil, nil, wrapUpstreamError(err, plan.Password)
				}
			case 12:
				if scram == nil || scram.expectedServerSignature == "" {
					return nil, nil, newPgWireError("scram_error", "unexpected SCRAM final message")
				}
				attrs := parseScramAttrs(string(frame.payload[4:]))
				presented := []byte(attrs["v"])
				expected := []byte(scram.expectedServerSignature)
				if len(presented) != len(expected) || subtle.ConstantTimeCompare(presented, expected) != 1 {
					return nil, nil, newPgWireError("scram_verification_failed", "SCRAM server signature did not verify")
				}
				scram = nil
			default:
				return nil, nil, newPgWireError("unsupported_auth_method", fmt.Sprintf("unsupported PostgreSQL auth type %d", authType))
			}
		case 'E':
			code, message := parseErrorFields(frame.payload)
			codeSuffix := ""
			if code != "" {
				codeSuffix = " (" + code + ")"
			}
			if message == "" {
				message = "unknown error"
			}
			detail := fmt.Sprintf("upstream rejected authentication%s: %s", codeSuffix, message)
			return nil, nil, newPgWireError("upstream_auth_failed", SanitizeErrorMessage(errors.New(detail), plan.Password))
		case 'S', 'K', 'N':
			replay = append(replay, frame.raw...)
		case 'Z':
			if !authenticated {
				return nil, nil, newPgWireError("upstream_not_authenticated", "upstream became ready without authenticating")
			}
			replay = append(replay, frame.raw...)
			if buffered := reader.Buffered(); buffered > 0 {
				leftover := make([]byte, buffered)
				if _, err := io.ReadFull(reader, leftover); err == nil {
					replay = append(replay, leftover...)
				}
			}
			_ = conn.SetDeadline(time.Time{})
			closeOnError = false
			return conn, replay, nil
		default:
			return nil, nil, newPgWireError("upstream_protocol_error", fmt.Sprintf("unexpected backend message '%c' during handshake", frame.kind))
		}
	}
}

func wrapUpstreamError(err error, password string) error {
	var wireErr *PgWireError
	if errors.As(err, &wireErr) {
		return wireErr
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return newPgWireError("upstream_timeout", "upstream handshake timed out")
	}
	return newPgWireError("upstream_error", SanitizeErrorMessage(err, password))
}

func sendCancelRequest(plan *SQLPlan, raw []byte, timeout time.Duration) error {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(plan.Host, strconv.Itoa(plan.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if plan.SSLMode != "disable" {
		tlsConn, tlsErr := upgradePostgresTLS(conn, plan, timeout)
		if tlsErr != nil {
			return tlsErr
		}
		conn = tlsConn
	}
	if err := writeAll(conn, raw); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	for {
		if _, err := conn.Read(buf); err != nil {
			return nil
		}
	}
}
