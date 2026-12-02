package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type freshTransport struct{ base http.RoundTripper }

func (t freshTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	r := req.Clone(req.Context())
	r.Header.Set("X-DLP-Nonce", hex.EncodeToString(nonce[:]))
	r.Header.Set("X-DLP-Time", strconv.FormatInt(time.Now().Unix(), 10))
	return t.base.RoundTrip(r)
}

func deviceKeyPair(cert, protected string) (tls.Certificate, error) {
	data, err := base64.StdEncoding.DecodeString(protected)
	if err != nil {
		return tls.Certificate{}, err
	}
	der, err := unprotectSecret(data)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair([]byte(cert), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// The pending key is separate so certificate renewal preserves the active identity.
func deviceIdentity(args []string) error {
	if len(args) != 2 || (args[0] != "request" && args[0] != "install") {
		return errors.New("usage: device-identity request CSR.pem | install CERT.pem")
	}
	dir := dataDir()
	c, _, err := loadConfig(dir)
	if err != nil {
		return err
	}
	if !c.Enrolled {
		return errors.New("device enrollment required")
	}
	pending := filepath.Join(dir, "pending-device-key.dpapi")
	uri := "urn:dlp:agent:" + c.AgentID
	if args[0] == "request" {
		var key ed25519.PrivateKey
		protected, err := os.ReadFile(pending)
		if os.IsNotExist(err) {
			_, key, err = ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				return err
			}
			protected, err = protectSecret(der)
			if err != nil {
				return err
			}
			f, err := os.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			_, writeErr := f.Write(protected)
			closeErr := f.Close()
			if writeErr != nil {
				return writeErr
			}
			if closeErr != nil {
				return closeErr
			}
		} else if err != nil {
			return err
		} else {
			der, err := unprotectSecret(protected)
			if err != nil {
				return err
			}
			parsed, err := x509.ParsePKCS8PrivateKey(der)
			if err != nil {
				return err
			}
			var ok bool
			key, ok = parsed.(ed25519.PrivateKey)
			if !ok {
				return errors.New("invalid pending device key")
			}
		}
		u, err := url.Parse(uri)
		if err != nil {
			return err
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{u}}, key)
		if err != nil {
			return err
		}
		return os.WriteFile(args[1], pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), 0600)
	}
	protected, err := os.ReadFile(pending)
	if err != nil {
		return err
	}
	cert, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	c.ClientKeyProtected = base64.StdEncoding.EncodeToString(protected)
	c.ClientCertPEM = string(cert)
	pair, err := deviceKeyPair(c.ClientCertPEM, c.ClientKeyProtected)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != uri || leaf.IsCA || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return fmt.Errorf("invalid certificate for %s", c.AgentID)
	}
	if err = saveConfig(dir, c); err != nil {
		return err
	}
	return os.Remove(pending)
}
