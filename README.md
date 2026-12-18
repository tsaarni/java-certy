# Certy

![](https://github.com/tsaarni/java-certy/workflows/unit-tests/badge.svg)
[![Maven Central](https://img.shields.io/maven-central/v/fi.protonode/certy)](https://search.maven.org/search?q=g:fi.protonode%20AND%20a:certy)

## Description

Certy is a simple to use Java API for creating X509 certificates on demand when running unit tests.
No more storing test certificates and private keys in the repository!

Java-certy is a version of similar tool for command line and Golang called [certyaml](https://github.com/tsaarni/certyaml), and [python-certy](https://github.com/tsaarni/python-certy) for Python.

## Documentation

Read the latest documentation [here](https://tsaarni.github.io/java-certy/).
For the latest releases, visit [Maven Central](https://central.sonatype.com/artifact/fi.protonode/certy).

## Example

Two credentials are created: `ca` and `server`.
Only minimal set of fields needs to be defined since defaults work for most use cases.
For example `ca` certificate will be self-signed root CA since issuer is not set.
The `server` certificate is set to be signed by `ca` and its subject alternative name is set to `app.127.0.0.1.nip.io` to allow its use as server certificate for given domain.
Key usage for end-entity certificates defaults to allow their use as both server and client certificates.
When the defaults are not correct for particular use, they can be overwritten by calling the [builder methods](https://tsaarni.github.io/java-certy/fi/protonode/certy/Credential.html#method-summary).

```java
Credential ca = new Credential().subject("CN=ca");
Credential server = new Credential().subject("CN=server")
                                    .issuer(ca)
                                    .subjectAltName("DNS:app.127.0.0.1.nip.io");
```

The `ca` certificate, `server` certificate and associated private key are written as PEM files:

```java
ca.writeCertificateAsPem(Paths.get("ca.pem"));
server.writeCertificateAsPem(Paths.get("server.pem"))
      .writePrivateKeyAsPem(Paths.get("server-key.pem"));
```

They can be stored in PKCS12 (or JKS) truststore and keystore:

```java
KeyStore truststore = KeyStore.getInstance("PKCS12");
truststore.load(null, null); // Required to initialize the keystore.
truststore.setCertificateEntry("ca", ca.getCertificate());
truststore.store(Files.newOutputStream(Paths.get("trusted.p12")), "secret".toCharArray());

KeyStore keystore = KeyStore.getInstance("PKCS12");
keystore.load(null, null);
keystore.setKeyEntry("server", server.getPrivateKey(), null, server.getCertificates());
keystore.store(Files.newOutputStream(Paths.get("server.p12")), "secret".toCharArray());
```

Following certificates were created:

```console
$ openssl x509 -in ca.pem -text -noout
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            df:98:08:51:ab:a4:4c:2f:2e:f3:c4:3f:7f:65:6c:b4
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN = ca
        Validity
            Not Before: Dec 17 12:29:44 2026 GMT
            Not After : Dec 17 12:29:44 2027 GMT
        Subject: CN = ca
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    ...
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Subject Key Identifier:
                65:8B:57:8E:05:EC:56:7E:A6:57:B9:ED:62:8A:BC:03:AB:45:E1:87
            X509v3 Authority Key Identifier:
                65:8B:57:8E:05:EC:56:7E:A6:57:B9:ED:62:8A:BC:03:AB:45:E1:87
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
    Signature Algorithm: ecdsa-with-SHA384
         ...

$ openssl x509 -in server.pem -text -noout
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            fd:39:f6:39:30:fd:58:3f:5a:b5:c3:70:f4:8d:df:6c
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN = ca
        Validity
            Not Before: Dec 17 12:29:44 2026 GMT
            Not After : Dec 17 12:29:44 2027 GMT
        Subject: CN = server
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    ...
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Subject Key Identifier:
                E8:BC:08:6F:51:79:8D:3D:6E:D6:1A:4B:61:9B:30:20:D9:A7:9E:1C
            X509v3 Authority Key Identifier:
                65:8B:57:8E:05:EC:56:7E:A6:57:B9:ED:62:8A:BC:03:AB:45:E1:87
            X509v3 Key Usage: critical
                Digital Signature, Key Encipherment, Key Agreement
            X509v3 Subject Alternative Name:
                DNS:app.127.0.0.1.nip.io
    Signature Algorithm: ecdsa-with-SHA384
         ...
```

And the content of keystores:

```console
$ keytool -list  -keystore trusted.p12 -storepass secret
Keystore type: PKCS12
Keystore provider: SUN

Your keystore contains 1 entry

ca, Jun 18, 2022, trustedCertEntry,
Certificate fingerprint (SHA-256): 3F:54:0D:F3:CE:A8:0A:E9:72:D1:55:96:2B:A2:4E:11:5E:96...

$ keytool -list -keystore server.p12 -storepass secret
Keystore type: PKCS12
Keystore provider: SUN

Your keystore contains 1 entry

server, Jun 18, 2022, PrivateKeyEntry,
Certificate fingerprint (SHA-256): 4E:6A:7C:57:B7:21:31:E2:58:6E:35:95:5F:26:4F:8F:F9:F4...
```

Check out the [unit tests](lib/src/test/java/fi/protonode/certy/) for more code examples.
