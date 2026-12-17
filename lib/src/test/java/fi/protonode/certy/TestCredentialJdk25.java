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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;

import javax.crypto.KEM;
import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;

import fi.protonode.certy.Credential.KeyType;

/**
 * Test cases for Credential class using JDK 25 and later.
 * Checks that ML-DSA and ML-KEM certificates, CRLs and keys work with JDK's own providers, without Bouncy Castle.
 */
class TestCredentialJdk25 {

    @Test
    void testMlDsaWithJdkProviders() throws Exception {
        Credential ca = new Credential().subject("CN=ca").keyType(KeyType.ML_DSA_87);
        Credential server = new Credential().subject("CN=server").keyType(KeyType.ML_DSA_65).issuer(ca);

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate caCert = (X509Certificate) cf
                .generateCertificate(new ByteArrayInputStream(ca.getCertificate().getEncoded()));
        X509Certificate serverCert = (X509Certificate) cf
                .generateCertificate(new ByteArrayInputStream(server.getCertificate().getEncoded()));
        serverCert.verify(caCert.getPublicKey());

        X509CRL crl = (X509CRL) cf.generateCRL(
                new ByteArrayInputStream(new CertificateRevocationList().add(server).getAsDer()));
        crl.verify(caCert.getPublicKey());
        assertTrue(crl.isRevoked(serverCert));

        // Sign with the private key parsed by JDK and verify with the certificate.
        PrivateKey key = KeyFactory.getInstance("ML-DSA")
                .generatePrivate(new PKCS8EncodedKeySpec(server.getPrivateKey().getEncoded()));
        assertEquals("ML-DSA", key.getAlgorithm());
        byte[] data = "hello".getBytes();
        Signature signer = Signature.getInstance("ML-DSA");
        signer.initSign(key);
        signer.update(data);
        byte[] sig = signer.sign();
        signer.initVerify(serverCert);
        signer.update(data);
        assertTrue(signer.verify(sig));
    }

    @Test
    void testMlKemWithJdkProviders() throws Exception {
        Credential ca = new Credential().subject("CN=ca").keyType(KeyType.ML_DSA_87);
        Credential kem = new Credential().subject("CN=kem").keyType(KeyType.ML_KEM_1024).issuer(ca);

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate caCert = (X509Certificate) cf
                .generateCertificate(new ByteArrayInputStream(ca.getCertificate().getEncoded()));
        X509Certificate kemCert = (X509Certificate) cf
                .generateCertificate(new ByteArrayInputStream(kem.getCertificate().getEncoded()));
        kemCert.verify(caCert.getPublicKey());

        // Encapsulate with the public key from the certificate and decapsulate with the private key parsed by JDK.
        PrivateKey key = KeyFactory.getInstance("ML-KEM")
                .generatePrivate(new PKCS8EncodedKeySpec(kem.getPrivateKey().getEncoded()));
        KEM mlKem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated encapsulated = mlKem.newEncapsulator(kemCert.getPublicKey()).encapsulate();
        SecretKey decapsulated = mlKem.newDecapsulator(key).decapsulate(encapsulated.encapsulation());
        assertArrayEquals(encapsulated.key().getEncoded(), decapsulated.getEncoded());
    }

}
