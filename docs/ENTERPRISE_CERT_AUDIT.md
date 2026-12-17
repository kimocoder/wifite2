# Offline enterprise authentication-server certificate audit

This check validates a supplied PEM server certificate against a supplied CA
bundle and expected DNS name. It uses OpenSSL's chain validation, validity-time,
TLS server-purpose and hostname checks. The system default trust locations are
not added to the supplied CA bundle.

```sh
python3 -m wifite.util.enterprise_cert_audit server.pem \
  --ca organization-ca.pem --hostname radius.example.org \
  --intermediates intermediates.pem
```

The intermediate bundle is optional. Exit status 0 indicates that OpenSSL
accepted the supplied chain and name, 1 indicates a failed verification, and
2 indicates invalid input or an operational error. OpenSSL 3 or newer is
required. OpenSSL can fall back to the certificate common name when no
subject-alternative name is present; stricter client policies may differ.

This does not connect to a network, check certificate revocation, observe the
certificate actually presented by an access point, or establish that clients
verify a server certificate. A complete enterprise assessment also requires a
controlled supplicant test using the actual client policy and authentication
infrastructure. See the [OpenSSL verification options](https://docs.openssl.org/3.0/man1/openssl-verification-options/)
and [FreeRADIUS EAP documentation](https://www.freeradius.org/documentation/freeradius-server/4.0.0/reference/raddb/mods-available/eap.html).
