package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/donovan-jasper/luftweht/internal/web"
	"github.com/spf13/cobra"
)

func (a *app) serve() *cobra.Command {
	var listen string
	var any bool
	cmd := &cobra.Command{
		Use:   "serve -d FILE",
		Short: "Serve the dashboard over HTTPS; does not need root",
		Args:  cobra.NoArgs,
	}
	db := database(cmd)
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8443", "address and port; loopback or the team's VPN, never a client network")
	cmd.Flags().BoolVar(&any, "listen-any", false, "allow listening on every interface")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if *db == "" {
			return errors.New("name the database with -d")
		}
		everywhere := errors.New("listening on every interface would expose the dashboard to the client network; name one address, or pass --listen-any")
		host, _, err := net.SplitHostPort(listen)
		if err != nil {
			return fmt.Errorf("--listen: %w", err)
		}
		if ip := net.ParseIP(host); !any && (host == "" || ip != nil && ip.IsUnspecified()) {
			return everywhere
		}
		noUsers := fmt.Errorf("no accounts yet; create one with: luftweht-discover user add -d %s NAME --role admin", *db)
		if _, err := os.Stat(*db); errors.Is(err, os.ErrNotExist) {
			return noUsers
		}
		s, err := a.open(*db)
		if err != nil {
			return err
		}
		defer s.Close()
		users, err := s.UserCount()
		if err != nil {
			return err
		}
		if users == 0 {
			return noUsers
		}
		cert, replaced, err := certificate(*db, host)
		if err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
		ln, err := net.Listen("tcp", listen)
		if err != nil {
			return err
		}
		defer ln.Close()
		// A name can resolve to the unspecified address.
		if tcp, ok := ln.Addr().(*net.TCPAddr); ok && tcp.IP.IsUnspecified() && !any {
			return everywhere
		}

		out := &lockedWriter{w: a.out}
		server := &http.Server{
			Handler:           web.New(s, web.Options{SecureCookies: true}),
			TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      2 * time.Minute,
			IdleTimeout:       2 * time.Minute,
			ErrorLog:          log.New(a.errOut, "", log.LstdFlags),
		}
		ctx, stop := interruptible(cmd.Context())
		defer stop()
		// Open event streams end with the run, so that Shutdown need not wait.
		server.BaseContext = func(net.Listener) context.Context { return ctx }
		shutdown := context.AfterFunc(ctx, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if server.Shutdown(ctx) != nil {
				server.Close()
			}
		})
		defer shutdown()
		if replaced {
			fmt.Fprintln(out, "the certificate had expired or did not cover --listen and was replaced; give your team the new fingerprint")
		}
		fmt.Fprintf(out, "certificate SHA-256 fingerprint: %s\n", fingerprint(cert.Certificate[0]))
		fmt.Fprintf(out, "dashboard: https://%s\n", ln.Addr())
		if err := server.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
	return cmd
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// certificate loads the self-signed certificate kept next to the database,
// creating it the first time. One that has expired or does not cover host is
// replaced, so that nobody learns to click through a browser warning.
func certificate(db, host string) (cert tls.Certificate, replaced bool, err error) {
	certFile, keyFile := db+".crt", db+".key"
	// A zone is how this machine picks an interface, not part of the address.
	host, _, _ = strings.Cut(host, "%")
	if _, err := os.Stat(certFile); !errors.Is(err, os.ErrNotExist) {
		if cert, err = tls.LoadX509KeyPair(certFile, keyFile); err != nil {
			return cert, false, err
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return cert, false, err
		}
		// Listening on every interface names no address to check.
		ip := net.ParseIP(host)
		anywhere := host == "" || ip != nil && ip.IsUnspecified()
		if time.Now().Before(leaf.NotAfter) && (anywhere || leaf.VerifyHostname(host) == nil) {
			return cert, false, nil
		}
		replaced = true
	}
	cert, err = newCertificate(certFile, keyFile, host)
	return cert, replaced, err
}

// newCertificate writes a key and a self-signed certificate for host.
func newCertificate(certFile, keyFile, host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "luftweht dashboard"},
		NotBefore:    time.Now().Add(-time.Hour),
		// Browsers refuse longer lived server certificates.
		NotAfter:    time.Now().AddDate(0, 0, 397),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if name, err := os.Hostname(); err == nil && name != "" {
		template.DNSNames = append(template.DNSNames, name)
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		template.IPAddresses = append(template.IPAddresses, ip)
	} else if ip == nil && host != "" {
		template.DNSNames = append(template.DNSNames, host)
	} else if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				template.IPAddresses = append(template.IPAddresses, n.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	// The key first: a certificate without its key would never be replaced.
	for _, f := range []struct {
		path, kind string
		data       []byte
	}{{keyFile, "EC PRIVATE KEY", private}, {certFile, "CERTIFICATE", der}} {
		if err := os.WriteFile(f.path, pem.EncodeToMemory(&pem.Block{Type: f.kind, Bytes: f.data}), 0o600); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}
