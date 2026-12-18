/*
 * Copyright Certy Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package fi.protonode.certy;

import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.util.io.pem.PemObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import fi.protonode.certy.Credential.ExtKeyUsage;
import fi.protonode.certy.Credential.KeyType;
import fi.protonode.certy.Credential.KeyUsage;

import static org.junit.jupiter.api.Assertions.*;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;

/**
 * Test cases for Credential class using JDK 1.8 and later.
 */
class TestCredentialJdk8 {

    @Test
    void testSubjectName() throws Exception {
        X509Certificate cert = new Credential().subject("CN=joe").getX509Certificate();
        assertNotNull(cert);
        assertEquals("CN=joe", cert.getSubjectX500Principal().getName());
    }

    @Test
    void testSubjectAltName() throws Exception {
        X509Certificate cert = new Credential().subject("CN=joe")
                .subjectAltNames(Arrays.asList("DNS:host.example.com", "URI:http://www.example.com", "IP:1.2.3.4"))
                .getX509Certificate();
        assertNotNull(cert);
        assertEquals("CN=joe", cert.getSubjectX500Principal().getName());
        Object[] expected = new Object[] {
                Arrays.asList(GeneralName.dNSName, "host.example.com"),
                Arrays.asList(GeneralName.uniformResourceIdentifier, "http://www.example.com"),
                Arrays.asList(GeneralName.iPAddress, "1.2.3.4") };
        assertArrayEquals(expected, cert.getSubjectAlternativeNames().toArray());
    }

    @Test
    void testDefaultKeySizes() throws Exception {
        Credential credEc = new Credential().subject("CN=joe");
        expectKey(credEc.getX509Certificate(), "EC", 384);
        Credential credRsa = new Credential().keyType(KeyType.RSA).subject("CN=joe");
        expectKey(credRsa.getX509Certificate(), "RSA", 3072);
    }

    @Test
    void testEcKeySizes() throws Exception {
        Credential cred = new Credential().subject("CN=joe")
                .keyType(KeyType.EC)
                .keySize(256);
        expectKey(cred.getX509Certificate(), "EC", 256);
        cred.keySize(384).generate();
        expectKey(cred.getX509Certificate(), "EC", 384);
        cred.keySize(521).generate();
        expectKey(cred.getX509Certificate(), "EC", 521);
    }

    @Test
    void testRsaKeySizes() throws Exception {
        Credential cred = new Credential().subject("CN=joe")
                .keyType(KeyType.RSA)
                .keySize(1024);
        expectKey(cred.getX509Certificate(), "RSA", 1024);
        cred.keySize(2048).generate();
        expectKey(cred.getX509Certificate(), "RSA", 2048);
        cred.keySize(4096).generate();
        expectKey(cred.getX509Certificate(), "RSA", 4096);
    }

    @Test
    void testExpires() throws Exception {
        Duration hour = Duration.of(1, ChronoUnit.HOURS);
        X509Certificate cert = new Credential().subject("CN=joe").expires(hour).getX509Certificate();
        assertNotNull(cert);
        assertEquals(hour, Duration.between(cert.getNotBefore().toInstant(), cert.getNotAfter().toInstant()));
    }

    @Test
    void testKeyUsage() throws Exception {
        Credential cred = new Credential().subject("CN=joe");

        // Order of the boolean array from:
        // boolean[] java.security.cert.X509Certificate.getKeyUsage()
        //
        // digitalSignature (0),
        // nonRepudiation (1),
        // keyEncipherment (2),
        // dataEncipherment (3),
        // keyAgreement (4),
        // keyCertSign (5),
        // cRLSign (6),
        // encipherOnly (7),
        // decipherOnly (8)
        assertArrayEquals(new boolean[] { true, false, false, false, false, false, false, false, false },
                cred.keyUsages(Arrays.asList(KeyUsage.DIGITAL_SIGNATURE)).getX509Certificate().getKeyUsage());

        assertArrayEquals(new boolean[] { true, false, true, false, false, false, false, false, false },
                cred.keyUsages(Arrays.asList(KeyUsage.DIGITAL_SIGNATURE, KeyUsage.KEY_ENCIPHERMENT))
                        .generate()
                        .getX509Certificate().getKeyUsage());

        assertArrayEquals(new boolean[] { true, true, true, true, true, true, true, true, true },
                cred.keyUsages(Arrays.asList(KeyUsage.DIGITAL_SIGNATURE, KeyUsage.NON_REPUDIATION,
                        KeyUsage.KEY_ENCIPHERMENT, KeyUsage.DATA_ENCIPHERMENT, KeyUsage.KEY_AGREEMENT,
                        KeyUsage.KEY_CERT_SIGN, KeyUsage.CRL_SIGN, KeyUsage.ENCIPHER_ONLY, KeyUsage.DECIPHER_ONLY))
                        .generate()
                        .getX509Certificate().getKeyUsage());
    }

    @Test
    void testExtendedKeyUsage() throws Exception {
        Credential cred = new Credential().subject("CN=joe");

        assertEquals(Arrays.asList(KeyPurposeId.anyExtendedKeyUsage.toString()),
                cred.extKeyUsages(Arrays.asList(ExtKeyUsage.ANY)).getX509Certificate().getExtendedKeyUsage());

        assertEquals(Arrays.asList(KeyPurposeId.id_kp_clientAuth.toString(), KeyPurposeId.id_kp_serverAuth.toString()),
                cred.extKeyUsages(Arrays.asList(ExtKeyUsage.CLIENT_AUTH, ExtKeyUsage.SERVER_AUTH))
                        .generate()
                        .getX509Certificate().getExtendedKeyUsage());

        assertEquals(
                Arrays.asList(KeyPurposeId.id_kp_clientAuth.toString(), KeyPurposeId.id_kp_serverAuth.toString(),
                        KeyPurposeId.id_kp_codeSigning.toString(), KeyPurposeId.id_kp_emailProtection.toString(),
                        KeyPurposeId.id_kp_OCSPSigning.toString(), KeyPurposeId.id_kp_timeStamping.toString()),
                cred.extKeyUsages(
                        Arrays.asList(ExtKeyUsage.CLIENT_AUTH, ExtKeyUsage.SERVER_AUTH, ExtKeyUsage.CODE_SIGNING,
                                ExtKeyUsage.EMAIL_PROTECTION, ExtKeyUsage.OCSP_SIGNING, ExtKeyUsage.TIME_STAMPING))
                        .generate()
                        .getX509Certificate().getExtendedKeyUsage());
    }

    @Test
    void testIssuer() throws Exception {
        Credential issuer = new Credential().subject("CN=ca");
        assertEquals("CN=ca", issuer.getX509Certificate().getSubjectX500Principal().toString());
        assertEquals("CN=ca", issuer.getX509Certificate().getIssuerX500Principal().toString());
        assertEquals(Integer.MAX_VALUE, issuer.getX509Certificate().getBasicConstraints()); // CA:true

        Credential endEntity = new Credential().subject("CN=end-entity").issuer(issuer);
        assertEquals("CN=end-entity", endEntity.getX509Certificate().getSubjectX500Principal().toString());
        assertEquals("CN=ca", endEntity.getX509Certificate().getIssuerX500Principal().toString());
        assertEquals(-1, endEntity.getX509Certificate().getBasicConstraints()); // CA:false
    }

    @Test
    void testCa() throws Exception {
        Credential issuer = new Credential().subject("CN=joe");
        assertArrayEquals(new boolean[] { false, false, false, false, false, true, true, false, false },
                issuer.getX509Certificate().getKeyUsage());
        assertEquals(Integer.MAX_VALUE, issuer.getX509Certificate().getBasicConstraints()); // CA:true

        issuer.ca(true).generate();
        assertArrayEquals(new boolean[] { false, false, false, false, false, true, true, false, false },
                issuer.getX509Certificate().getKeyUsage());
        assertEquals(Integer.MAX_VALUE, issuer.getX509Certificate().getBasicConstraints()); // CA:true

        Credential endEntity = new Credential().subject("CN=end-entity").issuer(issuer);
        assertArrayEquals(new boolean[] { true, false, false, false, true, false, false, false, false },
                endEntity.getX509Certificate().getKeyUsage());
        assertEquals(-1, endEntity.getX509Certificate().getBasicConstraints()); // CA:false
    }

    @Test
    void testRsaKeyUsages() throws Exception {
        Credential ca = new Credential().subject("CN=ca").keyType(KeyType.RSA);
        assertArrayEquals(new boolean[] { false, false, false, false, false, true, true, false, false },
                ca.getX509Certificate().getKeyUsage());
        Credential endEntity = new Credential().subject("CN=end-entity").keyType(KeyType.RSA).issuer(ca);
        assertArrayEquals(new boolean[] { true, false, true, false, false, false, false, false, false },
                endEntity.getX509Certificate().getKeyUsage());
    }

    @Test
    void testNotBeforeAndNotAfter() throws Exception {
        Date wantNotBefore = Date.from(Instant.parse("2022-01-01T09:00:00Z"));
        Date wantNotAfter = Date.from(Instant.parse("2022-02-01T09:00:00Z"));
        Duration defaultDuration = Duration.of(365, ChronoUnit.DAYS);

        X509Certificate cert1 = new Credential().subject("CN=joe").notBefore(wantNotBefore).getX509Certificate();
        assertNotNull(cert1);
        assertEquals(wantNotBefore, cert1.getNotBefore());
        assertEquals(Date.from(wantNotBefore.toInstant().plus(defaultDuration)), cert1.getNotAfter());

        X509Certificate cert2 = new Credential().subject("CN=joe").notBefore(wantNotBefore).notAfter(wantNotAfter)
                .getX509Certificate();
        assertNotNull(cert2);
        assertEquals(wantNotBefore, cert2.getNotBefore());
        assertEquals(wantNotAfter, cert2.getNotAfter());
    }

    @Test
    void testInvalidSubject() {
        Credential cred = new Credential();
        assertThrows(IllegalArgumentException.class, () -> cred.subject("Foo=Bar"));
    }

    @Test
    void testEmptySubjectAndSubjectAltNames() {
        // Both subject and subject alternative name cannot be empty.
        Credential cred = new Credential();
        assertThrows(IllegalArgumentException.class, () -> cred.getX509Certificate());
    }

    @Test
    void testInvalidSubjectAltName() {
        Credential cred = new Credential().subject("CN=joe");
        assertThrows(IllegalArgumentException.class, () -> cred.subjectAltName("EMAIL:user@example.com"));
        assertThrows(IllegalArgumentException.class, () -> cred.subjectAltName("URL:"));
        assertThrows(IllegalArgumentException.class, () -> cred.subjectAltName("IP:999.999.999.999"));
        assertThrows(IllegalArgumentException.class, () -> cred.subjectAltName("does-not-parse"));
    }

    @Test
    void testInvalidKeySize() {
        Credential cred1 = new Credential().subject("CN=joe").keyType(KeyType.EC).keySize(1);
        assertThrows(IllegalArgumentException.class, () -> cred1.getX509Certificate());

        Credential cred2 = new Credential().subject("CN=joe").keyType(KeyType.RSA).keySize(1);
        assertThrows(IllegalArgumentException.class, () -> cred2.getX509Certificate());

        Credential cred3 = new Credential().subject("CN=joe").keyType(KeyType.ML_DSA_44).keySize(44);
        assertThrows(IllegalArgumentException.class, () -> cred3.getX509Certificate());

        Credential cred4 = new Credential().subject("CN=joe").keyType(KeyType.ML_DSA_65).keySize(65);
        assertThrows(IllegalArgumentException.class, () -> cred4.getX509Certificate());

        Credential cred5 = new Credential().subject("CN=joe").keyType(KeyType.ML_DSA_87).keySize(87);
        assertThrows(IllegalArgumentException.class, () -> cred5.getX509Certificate());

        Credential ca = new Credential().subject("CN=ca");
        Credential cred6 = new Credential().subject("CN=joe").keyType(KeyType.ML_KEM_1024).keySize(1024).issuer(ca);
        assertThrows(IllegalArgumentException.class, () -> cred6.getX509Certificate());
    }

    @Test
    void testMlDsaKeyTypes() throws Exception {
        X509Certificate cert44 = new Credential().subject("CN=joe").keyType(KeyType.ML_DSA_44).getX509Certificate();
        assertEquals("ML-DSA-44", cert44.getPublicKey().getAlgorithm());
        assertEquals("ML-DSA-44", cert44.getSigAlgName());
        cert44.verify(cert44.getPublicKey(), new BouncyCastleProvider());

        X509Certificate cert65 = new Credential().subject("CN=joe").keyType(KeyType.ML_DSA_65).getX509Certificate();
        assertEquals("ML-DSA-65", cert65.getPublicKey().getAlgorithm());
        assertEquals("ML-DSA-65", cert65.getSigAlgName());
        cert65.verify(cert65.getPublicKey(), new BouncyCastleProvider());

        X509Certificate cert87 = new Credential().subject("CN=joe").keyType(KeyType.ML_DSA_87).getX509Certificate();
        assertEquals("ML-DSA-87", cert87.getPublicKey().getAlgorithm());
        assertEquals("ML-DSA-87", cert87.getSigAlgName());
        cert87.verify(cert87.getPublicKey(), new BouncyCastleProvider());
    }

    @Test
    void testMlDsaIssuer() throws Exception {
        Credential ca = new Credential().subject("CN=ca").keyType(KeyType.ML_DSA_87);
        Credential mlDsaEndEntity = new Credential().subject("CN=ml-dsa").keyType(KeyType.ML_DSA_65).issuer(ca);
        Credential ecEndEntity = new Credential().subject("CN=ec").issuer(ca);
        Credential ecCa = new Credential().subject("CN=ec-ca");
        Credential signedByEcCa = new Credential().subject("CN=ml-dsa").keyType(KeyType.ML_DSA_44).issuer(ecCa);

        assertArrayEquals(new boolean[] { false, false, false, false, false, true, true, false, false },
                ca.getX509Certificate().getKeyUsage());

        assertEquals("ML-DSA-87", mlDsaEndEntity.getX509Certificate().getSigAlgName());
        assertEquals("ML-DSA-65", mlDsaEndEntity.getX509Certificate().getPublicKey().getAlgorithm());
        assertArrayEquals(new boolean[] { true, false, false, false, false, false, false, false, false },
                mlDsaEndEntity.getX509Certificate().getKeyUsage()); // DigitalSignature only.
        mlDsaEndEntity.getX509Certificate().verify(ca.getX509Certificate().getPublicKey(), new BouncyCastleProvider());

        assertEquals("ML-DSA-87", ecEndEntity.getX509Certificate().getSigAlgName());
        assertEquals("EC", ecEndEntity.getX509Certificate().getPublicKey().getAlgorithm());
        ecEndEntity.getX509Certificate().verify(ca.getX509Certificate().getPublicKey(), new BouncyCastleProvider());

        assertEquals("SHA384WITHECDSA", signedByEcCa.getX509Certificate().getSigAlgName());
        assertEquals("ML-DSA-44", signedByEcCa.getX509Certificate().getPublicKey().getAlgorithm());
        signedByEcCa.getX509Certificate().verify(ecCa.getX509Certificate().getPublicKey(), new BouncyCastleProvider());
    }

    @Test
    void testMlKemKeyTypes() throws Exception {
        Credential ca = new Credential().subject("CN=ca").keyType(KeyType.ML_DSA_87);

        X509Certificate cert512 = new Credential().subject("CN=joe").keyType(KeyType.ML_KEM_512).issuer(ca)
                .getX509Certificate();
        assertEquals("ML-KEM-512", cert512.getPublicKey().getAlgorithm());
        cert512.verify(ca.getX509Certificate().getPublicKey(), new BouncyCastleProvider());

        X509Certificate cert768 = new Credential().subject("CN=joe").keyType(KeyType.ML_KEM_768).issuer(ca)
                .getX509Certificate();
        assertEquals("ML-KEM-768", cert768.getPublicKey().getAlgorithm());
        cert768.verify(ca.getX509Certificate().getPublicKey(), new BouncyCastleProvider());

        X509Certificate cert1024 = new Credential().subject("CN=joe").keyType(KeyType.ML_KEM_1024).issuer(ca)
                .getX509Certificate();
        assertEquals("ML-KEM-1024", cert1024.getPublicKey().getAlgorithm());
        cert1024.verify(ca.getX509Certificate().getPublicKey(), new BouncyCastleProvider());
        assertArrayEquals(new boolean[] { false, false, true, false, false, false, false, false, false },
                cert1024.getKeyUsage()); // KeyEncipherment only.
        assertEquals(-1, cert1024.getBasicConstraints()); // CA:false

        // CA:true can be set, but key usage stays KeyEncipherment only.
        X509Certificate kemCa = new Credential().subject("CN=joe").keyType(KeyType.ML_KEM_1024).issuer(ca).ca(true)
                .getX509Certificate();
        assertArrayEquals(new boolean[] { false, false, true, false, false, false, false, false, false },
                kemCa.getKeyUsage());
        assertEquals(Integer.MAX_VALUE, kemCa.getBasicConstraints()); // CA:true
    }

    @Test
    void testMlKemCannotSign() {
        // ML-KEM key cannot self-sign.
        Credential selfSigned = new Credential().subject("CN=joe").keyType(KeyType.ML_KEM_1024);
        assertThrows(IllegalArgumentException.class, () -> selfSigned.getX509Certificate());

        // ML-KEM key cannot sign other certificates.
        Credential ca = new Credential().subject("CN=ca");
        Credential kem = new Credential().subject("CN=kem").keyType(KeyType.ML_KEM_1024).issuer(ca);
        Credential endEntity = new Credential().subject("CN=end-entity").issuer(kem);
        assertThrows(UnsupportedOperationException.class, () -> endEntity.getX509Certificate());
    }

    @Test
    void testMlKemPems() throws Exception {
        Credential ca = new Credential().subject("CN=ca");
        Credential kem = new Credential().subject("CN=kem").keyType(KeyType.ML_KEM_1024).issuer(ca);

        expectPemCertificate(new BufferedReader(new StringReader(kem.getCertificateAsPem())), "CN=kem");
        expectPemPrivateKey(new BufferedReader(new StringReader(kem.getPrivateKeyAsPem())), "ML-KEM",
                new BouncyCastleProvider());
    }

    @Test
    void testMlDsaPems() throws Exception {
        Credential ca = new Credential().subject("CN=ca").keyType(KeyType.ML_DSA_87);
        Credential server = new Credential().subject("CN=server").keyType(KeyType.ML_DSA_87).issuer(ca);

        expectPemCertificate(new BufferedReader(new StringReader(server.getCertificateAsPem())), "CN=server");
        expectPemPrivateKey(new BufferedReader(new StringReader(server.getPrivateKeyAsPem())), "ML-DSA",
                new BouncyCastleProvider());
    }

    @Test
    void testGettingPemsAsStrings() throws Exception {
        Credential ca = new Credential().subject("CN=ca");
        Credential server = new Credential().subject("CN=server").issuer(ca).subjectAltName("DNS:localhost");
        Credential client = new Credential().subject("CN=client").keyType(KeyType.RSA).issuer(ca);

        expectPemCertificate(new BufferedReader(new StringReader(ca.getCertificateAsPem())), "CN=ca");
        expectPemPrivateKey(new BufferedReader(new StringReader(ca.getPrivateKeyAsPem())), "EC");

        expectPemCertificate(new BufferedReader(new StringReader(server.getCertificateAsPem())), "CN=server");
        expectPemPrivateKey(new BufferedReader(new StringReader(server.getPrivateKeyAsPem())), "EC");

        expectPemCertificate(new BufferedReader(new StringReader(client.getCertificateAsPem())), "CN=client");
        expectPemPrivateKey(new BufferedReader(new StringReader(client.getPrivateKeyAsPem())), "RSA");
    }

    @Test
    void testWritingPemFiles(@TempDir Path tempDir) throws Exception {
        Path certPath = tempDir.resolve("joe.pem");
        Path keyPath = tempDir.resolve("joe-key.pem");

        new Credential().subject("CN=joe").writeCertificateAsPem(certPath).writePrivateKeyAsPem(keyPath);
        expectPemCertificate(Files.newBufferedReader(certPath), "CN=joe");
        expectPemPrivateKey(Files.newBufferedReader(keyPath), "EC");
    }

    @Test
    void testCreateInMemoryPkcs12KeyStore() throws Exception {
        Credential ca = new Credential().subject("CN=ca");
        Credential client = new Credential().subject("CN=client").issuer(ca);

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("client", client.getPrivateKey(), null, client.getCertificates());
        ks.setCertificateEntry("ca", ca.getCertificate());
        assertEquals(2, ks.size());
        assertEquals(ca.getCertificate(), ks.getCertificate("ca"));
        assertEquals(client.getCertificate(), ks.getCertificate("client"));
    }

    @Test
    void testIntermediateCa() throws Exception {
        Credential ca = new Credential().subject("CN=ca");
        assertEquals("CN=ca", ca.getX509Certificate().getSubjectX500Principal().toString());
        assertEquals("CN=ca", ca.getX509Certificate().getIssuerX500Principal().toString());
        assertEquals(Integer.MAX_VALUE, ca.getX509Certificate().getBasicConstraints()); // CA:true

        Credential subCa = new Credential().subject("CN=sub-ca").issuer(ca).ca(true);
        assertEquals("CN=sub-ca", subCa.getX509Certificate().getSubjectX500Principal().toString());
        assertEquals("CN=ca", subCa.getX509Certificate().getIssuerX500Principal().toString());
        assertEquals(Integer.MAX_VALUE, subCa.getX509Certificate().getBasicConstraints()); // CA:true

        Credential endEntity = new Credential().subject("CN=end-entity").issuer(subCa);
        assertEquals("CN=end-entity", endEntity.getX509Certificate().getSubjectX500Principal().toString());
        assertEquals("CN=sub-ca", endEntity.getX509Certificate().getIssuerX500Principal().toString());
        assertEquals(-1, endEntity.getX509Certificate().getBasicConstraints()); // CA:false
    }

    @Test
    void testRegenerateWithChangedValues() throws Exception {
        // Defaults are chosen again when values are changed after generate().
        Credential cred = new Credential().subject("CN=joe");
        cred.generate();
        expectKey(cred.getX509Certificate(), "EC", 384);

        cred.keyType(KeyType.RSA).generate();
        expectKey(cred.getX509Certificate(), "RSA", 3072);

        cred.keyType(KeyType.ML_DSA_87).generate();
        assertEquals("ML-DSA-87", cred.getX509Certificate().getPublicKey().getAlgorithm());

        // Self-signed certificate is CA by default, but certificate with issuer is not.
        Credential ca = new Credential().subject("CN=ca");
        Credential endEntity = new Credential().subject("CN=end-entity");
        assertEquals(Integer.MAX_VALUE, endEntity.getX509Certificate().getBasicConstraints()); // CA:true
        endEntity.issuer(ca).generate();
        assertEquals(-1, endEntity.getX509Certificate().getBasicConstraints()); // CA:false
        assertArrayEquals(new boolean[] { true, false, false, false, true, false, false, false, false },
                endEntity.getX509Certificate().getKeyUsage());

        // Default key usages follow the key type.
        endEntity.keyType(KeyType.ML_DSA_87).generate();
        assertArrayEquals(new boolean[] { true, false, false, false, false, false, false, false, false },
                endEntity.getX509Certificate().getKeyUsage());
    }

    @Test
    void testSerialNumber() throws Exception {
        BigInteger serial = BigInteger.valueOf(1234);
        X509Certificate cert = new Credential().subject("CN=joe").serial(serial).getX509Certificate();
        assertEquals(serial, cert.getSerialNumber());

        // Serial number should have unique value, even if not set explicitly.
        X509Certificate certNoExplicitSerial1 = new Credential().subject("CN=joe").getX509Certificate();
        X509Certificate certNoExplicitSerial2 = new Credential().subject("CN=jen").getX509Certificate();
        assertNotEquals(BigInteger.valueOf(0), certNoExplicitSerial1.getSerialNumber());
        assertNotEquals(BigInteger.valueOf(0), certNoExplicitSerial2.getSerialNumber());
        assertNotEquals(certNoExplicitSerial1.getSerialNumber(), certNoExplicitSerial2.getSerialNumber());

        // Random serial number is positive and fits in 20 octets (RFC 5280).
        assertEquals(1, certNoExplicitSerial1.getSerialNumber().signum());
        assertTrue(certNoExplicitSerial1.getSerialNumber().toByteArray().length <= 20);

        // New serial number is used when certificate is generated again, unless set explicitly.
        Credential cred = new Credential().subject("CN=joe");
        BigInteger first = cred.getX509Certificate().getSerialNumber();
        assertNotEquals(first, cred.generate().getX509Certificate().getSerialNumber());
        cred.serial(serial).generate();
        assertEquals(serial, cred.getX509Certificate().getSerialNumber());
        assertEquals(serial, cred.generate().getX509Certificate().getSerialNumber());
    }

    @Test
    void testGetCertificatesWithChain() throws Exception {
        Credential rootCa = new Credential().subject("CN=ca");
        Credential subCa = new Credential().subject("CN=sub-ca").ca(true).issuer(rootCa);
        Credential subSubCa = new Credential().subject("CN=sub-sub-ca").ca(true).issuer(subCa);
        Credential cred = new Credential().subject("CN=end-entity").issuer(subSubCa);

        // Chain contains all sub CAs but not the root CA.
        Certificate[] chain = cred.getCertificates();
        assertEquals(3, chain.length);
        assertEquals(cred.getCertificate(), chain[0]);
        assertEquals(subSubCa.getCertificate(), chain[1]);
        assertEquals(subCa.getCertificate(), chain[2]);

        chain = subSubCa.getCertificates();
        assertEquals(2, chain.length);
        assertEquals(subSubCa.getCertificate(), chain[0]);
        assertEquals(subCa.getCertificate(), chain[1]);

        chain = subCa.getCertificates();
        assertEquals(1, chain.length);
        assertEquals(subCa.getCertificate(), chain[0]);

        chain = rootCa.getCertificates();
        assertEquals(1, chain.length);
        assertEquals(rootCa.getCertificate(), chain[0]);

        X509Certificate[] x509chain = cred.getX509Certificates();
        assertEquals(3, x509chain.length);
        assertEquals(cred.getX509Certificate(), x509chain[0]);
        assertEquals(subSubCa.getX509Certificate(), x509chain[1]);
        assertEquals(subCa.getX509Certificate(), x509chain[2]);
    }

    @Test
    void testGettingPemBundle() throws Exception {
        Credential rootCa = new Credential().subject("CN=ca");
        Credential subCa = new Credential().subject("CN=sub-ca").ca(true).issuer(rootCa);
        Credential subSubCa = new Credential().subject("CN=sub-sub-ca").ca(true).issuer(subCa);
        Credential cred = new Credential().subject("CN=end-entity").issuer(subSubCa);

        try (BufferedReader reader = new BufferedReader(new StringReader(cred.getCertificatesAsPem()));
                PEMParser parser = new PEMParser(reader)) {
            expectPemBlock(parser, "CN=end-entity");
            expectPemBlock(parser, "CN=sub-sub-ca");
            expectPemBlock(parser, "CN=sub-ca");
            assertNull(parser.readPemObject());
        }
    }

    @Test
    void testWritingPemBundle(@TempDir Path tempDir) throws Exception {
        Path endEntityPath = tempDir.resolve("end-entity.pem");

        Credential rootCa = new Credential().subject("CN=ca");
        Credential subCa = new Credential().subject("CN=sub-ca").ca(true).issuer(rootCa);
        Credential subSubCa = new Credential().subject("CN=sub-sub-ca").ca(true).issuer(subCa);
        Credential cred = new Credential().subject("CN=end-entity").issuer(subSubCa);

        cred.writeCertificatesAsPem(endEntityPath);

        try (BufferedReader reader = Files.newBufferedReader(endEntityPath);
                PEMParser parser = new PEMParser(reader)) {
            expectPemBlock(parser, "CN=end-entity");
            expectPemBlock(parser, "CN=sub-sub-ca");
            expectPemBlock(parser, "CN=sub-ca");
            assertNull(parser.readPemObject());
        }
    }

    @Test
    void testSignatureAlgorithm() throws Exception {
        // Default for RSA keys follows key strength.
        Credential ca = new Credential().subject("CN=ca").keyType(KeyType.RSA).keySize(3072);
        assertEquals("SHA256WITHRSA", ca.getX509Certificate().getSigAlgName());

        // Explicitly set signature algorithm, e.g. CNSA 1.0 requires SHA-384 with RSA 3072.
        ca.signatureAlgorithm("SHA384withRSA").generate();
        assertEquals("SHA384WITHRSA", ca.getX509Certificate().getSigAlgName());
        ca.getX509Certificate().verify(ca.getX509Certificate().getPublicKey());

        Credential endEntity = new Credential().subject("CN=end-entity").issuer(ca).signatureAlgorithm("SHA512withRSA");
        assertEquals("SHA512WITHRSA", endEntity.getX509Certificate().getSigAlgName());
        endEntity.getX509Certificate().verify(ca.getX509Certificate().getPublicKey());

        // Unknown algorithm, or algorithm that does not match the key.
        Credential invalid1 = new Credential().subject("CN=joe").signatureAlgorithm("not-an-algorithm");
        assertThrows(IllegalArgumentException.class, () -> invalid1.getX509Certificate());
        Credential invalid2 = new Credential().subject("CN=joe").signatureAlgorithm("SHA384withRSA");
        assertThrows(CertificateException.class, () -> invalid2.getX509Certificate());
    }

    @Test
    void testDefaultRsaSignatureAlgorithm() throws Exception {
        // Fake public keys are enough to check the choice, since generating large RSA keys is slow.
        KeyFactory kf = KeyFactory.getInstance("RSA");
        BigInteger e = BigInteger.valueOf(65537);
        assertEquals("SHA256WithRSAEncryption", Credential.signatureAlgorithm(
                kf.generatePublic(new RSAPublicKeySpec(BigInteger.ONE.shiftLeft(4095), e))));
        assertEquals("SHA256WithRSAEncryption", Credential.signatureAlgorithm(
                kf.generatePublic(new RSAPublicKeySpec(BigInteger.ONE.shiftLeft(7678), e))));
        assertEquals("SHA384WithRSAEncryption", Credential.signatureAlgorithm(
                kf.generatePublic(new RSAPublicKeySpec(BigInteger.ONE.shiftLeft(7679), e))));
        assertEquals("SHA512WithRSAEncryption", Credential.signatureAlgorithm(
                kf.generatePublic(new RSAPublicKeySpec(BigInteger.ONE.shiftLeft(15359), e))));
    }

    @Test
    void testCrlDistributionPointUri() throws Exception {
        X509CertificateHolder c = new X509CertificateHolder(new Credential().subject("CN=joe")
                .crlDistributionPointUri("http://example.com/crl.pem").getCertificate().getEncoded());
        Extension crlExtension = c.getExtension(Extension.cRLDistributionPoints);
        assertNotNull(crlExtension);
        DistributionPoint[] dps = CRLDistPoint.getInstance(crlExtension.getParsedValue()).getDistributionPoints();
        assertNotNull(dps);

        DistributionPointName expected = new DistributionPointName(
                new GeneralNames(
                        new GeneralName(GeneralName.uniformResourceIdentifier, "http://example.com/crl.pem")));

        assertArrayEquals(new DistributionPoint[] { new DistributionPoint(expected, null, null) }, dps);
    }

    // Helper methods.

    // Check expected key type and size.
    void expectKey(X509Certificate cert, String expectedKeyType, int expectedSize) {
        assertNotNull(cert);
        switch (expectedKeyType) {
            case "EC":
                assertEquals("EC", cert.getPublicKey().getAlgorithm());
                ECPublicKey ecKey = (ECPublicKey) cert.getPublicKey();
                ECParameterSpec spec = ecKey.getParams();
                assertEquals(expectedSize, spec.getOrder().bitLength());
                break;
            case "RSA":
                assertEquals("RSA", cert.getPublicKey().getAlgorithm());
                RSAPublicKey rsaKey = (RSAPublicKey) cert.getPublicKey();
                assertEquals(expectedSize, rsaKey.getModulus().bitLength());
                break;
            default:
                fail("invalid key type given to test case");
        }
    }

    // Check if reader yields certificate in PEM format and it has given subject
    // name.
    void expectPemCertificate(BufferedReader reader, String expectedDn) throws CertificateException, IOException {
        try (PEMParser parser = new PEMParser(reader)) {
            expectPemBlock(parser, expectedDn);
        }
    }

    // Read one object from PEM bundle, check it is certificate in PEM format and it
    // has given subject name.
    void expectPemBlock(PEMParser parser, String expectedDn) throws CertificateException, IOException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        PemObject obj = parser.readPemObject();
        assertEquals("CERTIFICATE", obj.getType());
        X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(obj.getContent()));
        assertEquals(expectedDn, cert.getSubjectX500Principal().toString());

    }

    // Check if reader yields private key in PEM format and it is of given type.
    void expectPemPrivateKey(BufferedReader reader, String expectedKeyType)
            throws IOException, InvalidKeySpecException, NoSuchAlgorithmException {
        expectPemPrivateKey(reader, expectedKeyType, null);
    }

    // Check if reader yields private key in PEM format and it is of given type, using given provider (or default if null).
    void expectPemPrivateKey(BufferedReader reader, String expectedKeyType, Provider provider)
            throws IOException, InvalidKeySpecException, NoSuchAlgorithmException {
        try (PEMParser parser = new PEMParser(reader)) {
            PemObject obj = parser.readPemObject();
            assertEquals("PRIVATE KEY", obj.getType());
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(obj.getContent());
            // Will throw if key is not right type.
            KeyFactory kf = (provider == null) ? KeyFactory.getInstance(expectedKeyType)
                    : KeyFactory.getInstance(expectedKeyType, provider);
            kf.generatePrivate(spec);
        }
    }
}
