# Loopback DoH test certificate

`test-cert.pem` and `test-key.pem` are a deliberately public, self-signed test
fixture, not credentials for any service. The certificate has only the
`cloudflare-dns.com` test SAN and is trusted solely through a temporary
non-TUN sing-box child's `tls.certificate_path`; no OS trust store changes.
The SOCKS/DoH server listens on loopback and never connects to the remote IPs.

The certificate was generated with OpenSSL and expires in November 2036.
Regenerate both files together before expiry, from bash (a WindowsApps OpenSSL
binary may fail when spawned directly by native Python):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout test-key.pem -out test-cert.pem \
  -subj '/CN=cloudflare-dns.com' \
  -addext 'subjectAltName=DNS:cloudflare-dns.com'
```
