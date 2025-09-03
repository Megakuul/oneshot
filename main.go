package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/pterm/pterm"
)

func main() {
	debug, _ := pterm.DefaultInteractiveConfirm.
		WithDefaultValue(false).Show("Use debug logs")
	if debug {
		pterm.DefaultLogger = *pterm.DefaultLogger.WithLevel(pterm.LogLevelDebug)
	} else {
		pterm.DefaultLogger = *pterm.DefaultLogger.WithLevel(pterm.LogLevelDebug)
	}

	entrypoint, _ := pterm.DefaultInteractiveTextInput.
		WithDefaultValue("0.0.0.0:9000").Show("Enter entrypoint")
	host, _, err := net.SplitHostPort(entrypoint)
	if err != nil {
		pterm.DefaultLogger.Error(fmt.Sprintf("[bootstrap]: %v", err))
		return
	}

	client := http.Client{}
	mux := http.NewServeMux()

	for {
		ok, _ := pterm.DefaultInteractiveConfirm.
			WithDefaultValue(true).Show("Add endpoint")
		if !ok {
			break
		}

		route, _ := pterm.DefaultInteractiveTextInput.
			WithDefaultValue("/").Show("Enter route")
		if !strings.HasPrefix(route, "/") {
			route = fmt.Sprint("/", route)
		}
		if !strings.HasSuffix(route, "/") {
			route = fmt.Sprint(route, "/")
		}
		rewrite, _ := pterm.DefaultInteractiveTextInput.
			WithDefaultValue(route).Show("Enter rewrite [default none]")
		if !strings.HasPrefix(rewrite, "/") {
			rewrite = fmt.Sprint("/", rewrite)
		}
		if !strings.HasSuffix(rewrite, "/") {
			rewrite = fmt.Sprint(rewrite, "/")
		}
		endpoint, _ := pterm.DefaultInteractiveTextInput.
			WithDefaultValue("http://127.0.0.1:8080").Show("Enter entrypoint")
		_, err := url.Parse(endpoint)
		if err != nil {
			pterm.DefaultLogger.Error(fmt.Sprintf("[bootstrap]: %v", err))
			return
		}

		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			url, _ := url.Parse(endpoint)
			url.Path = strings.Replace(r.URL.Path, route, rewrite, 1)
			prefix := fmt.Sprintf("[%s%s -> %s%s]",
				entrypoint, r.URL.Path,
				endpoint, url.Path,
			)
			url.RawQuery = r.URL.RawQuery

			request, err := http.NewRequest(r.Method, url.String(), r.Body)
			if err!=nil {
				pterm.DefaultLogger.Error(fmt.Sprintf("%s: %v", prefix, err))
				return
			}
			for key, values := range r.Header {
				for _, value := range values {
					request.Header.Add(key, value)
				}
			}

			pterm.DefaultLogger.Debug(fmt.Sprintf("%s: handling incomming request", prefix))

			response, err := client.Do(request)
			if err != nil {
				pterm.DefaultLogger.Error(fmt.Sprintf("%s: %v", prefix, err))
				return
			}
			defer response.Body.Close()
			for key, values := range response.Header {
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			w.WriteHeader(response.StatusCode)
			_, err = io.Copy(w, response.Body)
			if err != nil {
				pterm.DefaultLogger.Error(fmt.Sprintf("%s: %v", prefix, err))
				return
			}
		})
	}

	tlsCert, err := bootstrapTLS(host)
	if err != nil {
		pterm.DefaultLogger.Error(fmt.Sprintf("[bootstrap]: %v", err))
		return
	}

	server := &http.Server{Addr: entrypoint, Handler: mux}
	go func() {
		listener, err := net.Listen("tcp", entrypoint)
		if err != nil {
			pterm.DefaultLogger.Error(fmt.Sprintf("[server]: %v", err))
			return
		}
		if tlsCert != nil {
			tlsListener := tls.NewListener(listener, &tls.Config{
				Certificates: []tls.Certificate{*tlsCert},
			})
			err := server.Serve(tlsListener)
			if err != nil {
				pterm.DefaultLogger.Error(fmt.Sprintf("[server]: %v", err))
				return
			}
		} else {
			err := server.Serve(listener)
			if err != nil {
				pterm.DefaultLogger.Error(fmt.Sprintf("[server]: %v", err))
				return
			}
		}
	}()

	if tlsCert != nil {
		spinner, _ := pterm.DefaultSpinner.Start(fmt.Sprintf("Proxy running on https://%s", entrypoint))
		defer spinner.Stop()
	} else {
		spinner, _ := pterm.DefaultSpinner.Start(fmt.Sprintf("Proxy running on http://%s", entrypoint))
		defer spinner.Stop()
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, os.Kill)
	<-sigs
	server.Close()
}

func bootstrapTLS(entrypoint string) (*tls.Certificate, error) {
	useTLS, _ := pterm.DefaultInteractiveConfirm.
		WithDefaultValue(false).Show("Add TLS to the entrypoint")
	if !useTLS {
		return nil, nil
	}
	basePath, _ := pterm.DefaultInteractiveTextInput.
		WithDefaultValue(os.TempDir()).Show("Enter TLS credential basepath")

	certPath := filepath.Join(basePath, "oneshot.crt")
	keyPath := filepath.Join(basePath, "oneshot.key")
	tlsCertificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err == nil {
		pterm.DefaultLogger.Debug("[bootstrap]: reusing existing tls credentials...")
		return &tlsCertificate, nil
	}
	pterm.DefaultLogger.Debug("[bootstrap]: generating new tls credentials...")

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rawKey, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	keyFile, err := os.Create(keyPath)
	if err != nil {
		return nil, err
	}
	defer keyFile.Close()
	err = pem.Encode(keyFile, &pem.Block{Type: "PRIVATE KEY", Bytes: rawKey})
	if err != nil {
		return nil, err
	}

	cert := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: "Oneshot Dev Certificate",
		},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		IsCA:        false,
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
	}
	if entrypoint != "" && entrypoint != "0.0.0.0" {
		cert.IPAddresses = append(cert.IPAddresses, net.ParseIP(entrypoint))
	}
	rawCert, err := x509.CreateCertificate(rand.Reader, cert, cert, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}
	certFile, err := os.Create(certPath)
	if err != nil {
		return nil, err
	}
	defer certFile.Close()
	err = pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: rawCert})
	if err != nil {
		return nil, err
	}

	cmdStyle := pterm.NewStyle(pterm.FgGray)
	pterm.DefaultBasicText.Print("\n")
	pterm.DefaultBasicText.Printfln("In RHEL/Fedora use the following to install the Certificate")
	pterm.DefaultBasicText.Printf(" \"")
	pterm.DefaultBasicText.WithStyle(cmdStyle).
		Printf("sudo cp '%s' /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust extract", certFile.Name())
	pterm.DefaultBasicText.Printfln("\"\n")

	pterm.DefaultBasicText.Printfln("In Debian/Ubuntu use the following to install the Certificate")
	pterm.DefaultBasicText.Printf(" \"")
	pterm.DefaultBasicText.WithStyle(cmdStyle).
		Printf("sudo cp '%s' /usr/local/share/ca-certificates/ && sudo update-ca-certificates", certFile.Name())
	pterm.DefaultBasicText.Printfln("\"\n")

	pterm.DefaultBasicText.Printfln("Using another distro? Help yourself 🗿🗿🗿\n")

	tlsCertificate, err = tls.LoadX509KeyPair(certPath, keyPath)
	return &tlsCertificate, err
}
