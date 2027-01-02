// Package enroll makes a sensor known to Core and keeps the identity that Core
// gives it. In the enrollment the sensor decides whom it trusts for good: Core's
// CA is the one with the fingerprint that came with the token, and no other.
package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	synapsev1 "github.com/EForce11/WatchTower/pkg/synapse/v1"
)

const (
	timeLimit   = 30 * time.Second
	maxAnswer   = 64 << 10 // bytes of Core's answer
	maxToken    = 512
	maxInput    = 4 << 10 // bytes read for a token
	maxFromCore = 300     // bytes of Core's error message that are repeated
	maxRefusal  = 600     // bytes of why a certificate is refused
)

var (
	agentIDForm    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	serverNameForm = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	tokenForm      = regexp.MustCompile(`^[\x21-\x7e]+$`) // printable ASCII, no space

	errTokenForm = fmt.Errorf("the token must be 1 to %d printable characters without spaces", maxToken)
)

// Options of an enrollment.
type Options struct {
	Address       string   // host:port of Core
	ServerName    string   // name in Core's certificate; empty: the host of Address
	Token         string   // one-time token; never from a command-line argument
	CAFingerprint [32]byte // SHA-256 of Core's CA certificate in DER form
	StateDir      string
	Version       string // of the sensor
	Force         bool   // replace an identity that is there
}

// check validates what needs no file system and returns the server name.
func (o *Options) check() (string, error) {
	host, port, err := net.SplitHostPort(o.Address)
	if err != nil || host == "" || port == "" {
		return "", fmt.Errorf("the address of Core %q must be host:port", o.Address)
	}
	name := o.ServerName
	if name == "" {
		name, _, _ = strings.Cut(host, "%") // an IPv6 zone is no part of a name
	}
	if !serverNameForm.MatchString(name) {
		return "", fmt.Errorf("%q is not a server name", name)
	}
	return name, checkToken(o.Token)
}

func checkToken(token string) error {
	if len(token) > maxToken || !tokenForm.MatchString(token) {
		return errTokenForm
	}
	return nil
}

// ReadToken reads the token from standard input or a file. An argument would be
// visible to every user of the host.
func ReadToken(r io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return "", fmt.Errorf("read the token: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if len(data) > maxInput {
		return "", errTokenForm
	}
	if err := checkToken(token); err != nil {
		return "", err
	}
	return token, nil
}

// Enroll creates a key, has Core sign a certificate for it and saves both in
// the state folder. It changes nothing there unless it succeeds.
func Enroll(ctx context.Context, o Options) (Identity, error) { //nolint:gocritic // options are passed once
	name, err := o.check()
	if err != nil {
		return Identity{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeLimit)
	defer cancel()
	// Everything that can be refused here is refused before the token is used.
	state, err := openState(o.StateDir)
	if err != nil {
		return Identity{}, err
	}
	defer state.close()
	if err := state.mayEnroll(o.Force); err != nil {
		return Identity{}, err
	}
	if err := state.removeLeftovers(); err != nil {
		return Identity{}, err
	}
	folder, err := state.newFolder()
	if err != nil {
		return Identity{}, err
	}
	defer folder.discard()

	key, csr, err := folder.newKey()
	if err != nil {
		return Identity{}, err
	}
	if err := beforeStep("connect"); err != nil {
		return Identity{}, err
	}
	answer, ca, err := request(ctx, &o, name, csr)
	if err != nil {
		return Identity{}, err
	}
	id, err := folder.install(answer, ca, &key.PublicKey, name)
	switch {
	case err == nil:
		return id, nil
	case folder.installed:
		return Identity{}, fmt.Errorf("the new identity is in place, but finishing failed: %w", err)
	}
	return Identity{}, fmt.Errorf("%w; Core has used the token, so a new token is needed", err)
}

func newRequest() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("create the key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create the signing request: %w", err)
	}
	return key, csr, nil
}

// NewClient prepares a connection to Core. Nothing outside of the configuration
// has a say in it: no proxy from the environment, and no service config from
// DNS, which nobody has authenticated.
func NewClient(address string, options ...grpc.DialOption) (*grpc.ClientConn, error) {
	options = append(options, grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry())
	// The target is a URL, in which the zone of fe80::1%eth0 must be escaped.
	return grpc.NewClient("passthrough:///"+strings.ReplaceAll(address, "%", "%25"), options...)
}

// request sends the token to the Core that shows the pinned CA, and returns the
// answer and that CA.
func request(ctx context.Context, o *Options, name string, csr []byte) (*synapsev1.EnrollAgentResponse, *x509.Certificate, error) {
	chain, err := shownChain(ctx, o.Address, name)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to Core at %s: %w", o.Address, err)
	}
	refuse := func(err error) error {
		return fmt.Errorf("Core at %s is not trusted, the token was not sent: %s", o.Address, printable(err.Error()))
	}
	ca, err := pinnedCA(chain, o.CAFingerprint, name)
	if err != nil {
		return nil, nil, refuse(err)
	}
	server := &pinnedServer{}
	conn, err := NewClient(o.Address, grpc.WithTransportCredentials(credentials.NewTLS(server.config(ca, name))))
	if err != nil {
		return nil, nil, fmt.Errorf("connect to Core at %s: %w", o.Address, err)
	}
	defer func() { _ = conn.Close() }()
	host, err := os.Hostname()
	if err != nil {
		return nil, nil, fmt.Errorf("name of this host: %w", err)
	}
	answer, err := synapsev1.NewAgentServiceClient(conn).EnrollAgent(ctx, &synapsev1.EnrollAgentRequest{
		Token: o.Token, CsrDer: csr, Hostname: host, AgentVersion: o.Version,
	}, grpc.MaxCallRecvMsgSize(maxAnswer))
	switch {
	case err == nil:
		return answer, ca, nil
	case server.accepted.Load():
		// The handshake was fine, so the token may have arrived.
		return nil, nil, fmt.Errorf("enroll at %s: %w; Core may have used the token, then a new token is needed",
			o.Address, callError(ctx, err, o.Token))
	default:
		return nil, nil, fmt.Errorf("connect to Core at %s, the token was not sent: %w", o.Address, callError(ctx, err, o.Token))
	}
}

// callError repeats what a failed call says without the token, which Core may
// have put into its message, and without control characters.
func callError(ctx context.Context, err error, token string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s := status.Convert(err)
	message := strings.ReplaceAll(s.Message(), token, "[token]")
	if len(message) > maxFromCore {
		message = message[:maxFromCore]
	}
	return fmt.Errorf("%s: %q", s.Code(), message)
}

// printable cuts and cleans an error about a certificate: it repeats names that
// whoever answered has chosen.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	if len(s) > maxRefusal {
		s = s[:maxRefusal] + "..."
	}
	return s
}

// shownChain returns the certificates that the server at address shows. It
// trusts nobody, so the handshake always ends with an error, which has them, and
// nothing is ever sent over this connection.
func shownChain(ctx context.Context, address, name string) ([]*x509.Certificate, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = raw.Close() }()
	err = tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: name, NextProtos: []string{"h2"}, RootCAs: x509.NewCertPool(),
	}).HandshakeContext(ctx)
	var untrusted *tls.CertificateVerificationError
	switch {
	case errors.As(err, &untrusted):
		return untrusted.UnverifiedCertificates, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err == nil:
		return nil, errors.New("a certificate was accepted without a root")
	}
	return nil, err
}

// pinnedServer notes whether the server of a connection was accepted.
type pinnedServer struct{ accepted atomic.Bool }

// config accepts only a server with a certificate of ca.
func (p *pinnedServer) config(ca *x509.Certificate, name string) *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: name,
		RootCAs:    roots,
		VerifyConnection: func(cs tls.ConnectionState) error {
			err := checkServerLeaf(cs.PeerCertificates[0])
			if err == nil {
				p.accepted.Store(true)
			}
			return err
		},
	}
}

// pinnedCA returns the CA with the fingerprint, if the chain leads to it. The
// connection checks that again; this is for what can be said about a refusal.
func pinnedCA(chain []*x509.Certificate, fingerprint [32]byte, name string) (*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("Core sent no certificate")
	}
	var ca *x509.Certificate
	intermediates := x509.NewCertPool()
	for _, c := range chain {
		if sha256.Sum256(c.Raw) == fingerprint {
			ca = c
		} else {
			intermediates.AddCert(c)
		}
	}
	if ca == nil {
		return nil, fmt.Errorf("no certificate of Core's chain has the CA fingerprint: wanted %s, the last one sent has %s",
			hexOf(fingerprint), hexOf(sha256.Sum256(chain[len(chain)-1].Raw)))
	}
	if !ca.BasicConstraintsValid || !ca.IsCA {
		return nil, errors.New("the certificate with the CA fingerprint is not a CA certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: name,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate of Core: %w", explainTime(err))
	}
	if err := checkServerLeaf(chain[0]); err != nil {
		return nil, err
	}
	return ca, nil
}

func hexOf(sum [32]byte) string { return fmt.Sprintf("%x", sum) }

// isFor says whether c is an end certificate that names this usage. Verify
// accepts one that names none.
func isFor(c *x509.Certificate, usage x509.ExtKeyUsage) bool {
	return !c.IsCA && slices.Contains(c.ExtKeyUsage, usage)
}

func checkServerLeaf(c *x509.Certificate) error {
	if !isFor(c, x509.ExtKeyUsageServerAuth) {
		return errors.New("certificate of Core: it is not a server certificate")
	}
	return nil
}

// explainTime adds the time of this host: a wrong clock is a usual reason on a
// computer without a battery.
func explainTime(err error) error {
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return fmt.Errorf("the clock of this host says %s: %w", time.Now().Format(time.RFC3339), err)
	}
	return err
}

// checkAnswer checks what Core sent before any of it is saved.
func checkAnswer(answer *synapsev1.EnrollAgentResponse, ca *x509.Certificate, key *ecdsa.PublicKey) (*x509.Certificate, error) {
	if !agentIDForm.MatchString(answer.GetAgentId()) {
		return nil, fmt.Errorf("answer of Core: agent_id %.80q is not valid", answer.GetAgentId())
	}
	cert, err := x509.ParseCertificate(answer.GetCertificateDer())
	if err != nil {
		return nil, fmt.Errorf("answer of Core: certificate_der: %w", err)
	}
	if !key.Equal(cert.PublicKey) {
		return nil, errors.New("answer of Core: the certificate is for another key")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil, fmt.Errorf("answer of Core: certificate: %w", explainTime(err))
	}
	if !isFor(cert, x509.ExtKeyUsageClientAuth) {
		return nil, errors.New("answer of Core: the certificate is not a client certificate")
	}
	chain, err := x509.ParseCertificates(answer.GetCaChainDer())
	if err != nil {
		return nil, fmt.Errorf("answer of Core: ca_chain_der: %w", err)
	}
	if !slices.ContainsFunc(chain, ca.Equal) {
		return nil, errors.New("answer of Core: ca_chain_der lacks the CA with the fingerprint")
	}
	return cert, nil
}
