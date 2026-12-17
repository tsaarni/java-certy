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

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.EllipticCurve;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.CertIOException;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Credential is a builder class for generating certificates and PKI hierarchies programmatically.
 * It is intended to be used in unit tests to create test certificates on-demand, to make it unnecessary to commit them into git repo as test data.
 */
public class Credential {

    /** Key type values for {@link #keyType}. */
    public enum KeyType {
        /**
         * EC key type.
         */
        EC,
        /**
         * RSA key type.
         */
        RSA,
        /**
         * Ed25519 key type. Ed25519 is supported in JDK 15 and later.
         */
        ED25519,
        /**
         * ML-DSA-44 key type.
         * On JDK versions before 25, Bouncy Castle provider is required to verify signatures or parse keys.
         */
        ML_DSA_44,
        /**
         * ML-DSA-65 key type.
         * On JDK versions before 25, Bouncy Castle provider is required to verify signatures or parse keys.
         */
        ML_DSA_65,
        /**
         * ML-DSA-87 key type.
         * On JDK versions before 25, Bouncy Castle provider is required to verify signatures or parse keys.
         */
        ML_DSA_87,
        /**
         * ML-KEM-512 key type. ML-KEM keys cannot sign, so the issuer must be set.
         * On JDK versions before 25, Bouncy Castle provider is required to parse keys.
         */
        ML_KEM_512,
        /**
         * ML-KEM-768 key type. ML-KEM keys cannot sign, so the issuer must be set.
         * On JDK versions before 25, Bouncy Castle provider is required to parse keys.
         */
        ML_KEM_768,
        /**
         * ML-KEM-1024 key type. ML-KEM keys cannot sign, so the issuer must be set.
         * On JDK versions before 25, Bouncy Castle provider is required to parse keys.
         */
        ML_KEM_1024
    }

    /** Key usage values for {@link #keyUsages}. */
    public enum KeyUsage {
        DIGITAL_SIGNATURE(org.bouncycastle.asn1.x509.KeyUsage.digitalSignature),
        NON_REPUDIATION(org.bouncycastle.asn1.x509.KeyUsage.nonRepudiation),
        KEY_ENCIPHERMENT(org.bouncycastle.asn1.x509.KeyUsage.keyEncipherment),
        DATA_ENCIPHERMENT(org.bouncycastle.asn1.x509.KeyUsage.dataEncipherment),
        KEY_AGREEMENT(org.bouncycastle.asn1.x509.KeyUsage.keyAgreement),
        KEY_CERT_SIGN(org.bouncycastle.asn1.x509.KeyUsage.keyCertSign),
        CRL_SIGN(org.bouncycastle.asn1.x509.KeyUsage.cRLSign),
        ENCIPHER_ONLY(org.bouncycastle.asn1.x509.KeyUsage.encipherOnly),
        DECIPHER_ONLY(org.bouncycastle.asn1.x509.KeyUsage.decipherOnly);

        private int val;

        private KeyUsage(int val) {
            this.val = val;
        }

        public int getValue() {
            return val;
        }
    }

    /** Extended key usage values for {@link #extKeyUsages}. */
    public enum ExtKeyUsage {
        ANY(KeyPurposeId.anyExtendedKeyUsage),
        SERVER_AUTH(KeyPurposeId.id_kp_serverAuth),
        CLIENT_AUTH(KeyPurposeId.id_kp_clientAuth),
        CODE_SIGNING(KeyPurposeId.id_kp_codeSigning),
        EMAIL_PROTECTION(KeyPurposeId.id_kp_emailProtection),
        TIME_STAMPING(KeyPurposeId.id_kp_timeStamping),
        OCSP_SIGNING(KeyPurposeId.id_kp_OCSPSigning);

        private KeyPurposeId val;

        private ExtKeyUsage(KeyPurposeId val) {
            this.val = val;
        }

        public KeyPurposeId getValue() {
            return val;
        }
    }

    // Bouncy Castle provider, used for ML-DSA and ML-KEM since they are not available in JDK before version 25.
    // The provider is not registered globally, to avoid side effects on the caller's JCA configuration.
    private static final BouncyCastleProvider BC_PROVIDER = new BouncyCastleProvider();

    // Attributes set by user via builder methods.
    protected X500Name subject;
    private GeneralNames subjectAltNames;
    private KeyType keyType;
    private int keySize;
    private Duration expires;
    private Date notBefore;
    private Date notAfter;
    private List<KeyUsage> keyUsages;
    private List<ExtKeyUsage> extKeyUsages;
    protected Credential issuer;
    private Boolean isCa;
    protected BigInteger serial;
    private String crlDistributionPointUri;
    private String signatureAlgorithm;

    // Generated attributes.
    protected KeyPair keyPair;
    protected Certificate certificate;

    /**
     * Creates new credential builder.
     */
    public Credential() {
        keyUsages = new ArrayList<>();
        extKeyUsages = new ArrayList<>();
        // Defaults will be set after builder methods, when generate() is called.
    }

    /**
     * Defines the distinguished name for the certificate (mandatory).<p>
     * Example: {@code "CN=Joe"}.
     *
     * @param val Subject name.
     * @return The Credential itself.
     */
    public Credential subject(String val) {
        this.subject = new X500Name(val);
        return this;
    }

    /**
     * Defines an optional list of values for x509 Subject Alternative Name extension.<p>
     * Examples: {@code "DNS:www.example.com"},
     *           {@code "IP:1.2.3.4"},
     *           {@code "URI:https://www.example.com"}.
     * @param val List of subject alternative names.
     * @return The Credential itself.
     */
    public Credential subjectAltNames(List<String> val) {
        this.subjectAltNames = asGeneralNames(val);
        return this;
    }

    /**
     * Defines an optional value for x509 Subject Alternative Name extension.<p>
     * Examples: {@code "DNS:www.example.com"},
     *           {@code "IP:1.2.3.4"},
     *           {@code "URI:https://www.example.com"}.
     *
     * @param val Subject alternative name.
     * @return The Credential itself.
     */
    public Credential subjectAltName(String val) {
        this.subjectAltNames = asGeneralNames(Arrays.asList(val));
        return this;
    }

    /**
     * Defines the certificate key algorithm.
     * Defaults to {@code KeyType.EC} if not set.
     *
     * @param val Key type.
     * @return The Credential itself.
     */
    public Credential keyType(KeyType val) {
        this.keyType = val;
        return this;
    }

    /**
     * Defines the key length in bits.
     * Not used for ML-DSA or ML-KEM.
     * Default value is 384 (EC) or 3072 (RSA) if keySize is not set.
     * <p>
     * Examples:
     * For keyType EC: 256, 384, 521.
     * For keyType RSA: 1024, 2048, 3072, 4096.
     * For keyType ED25519: 255.
     *
     * @param val Key size.
     * @return The Credential itself.
     */
    public Credential keySize(int val) {
        this.keySize = val;
        return this;
    }

    /**
     * Defines {@link #notAfter} by duration from current time.
     * {@link #notAfter} takes precedence over expires.
     * The default value is 1 year if {@code expires} is not set.
     *
     * @param val Time until expiration.
     * @return The Credential itself.
     */
    public Credential expires(Duration val) {
        this.expires = val;
        return this;
    }

    /**
     * Defines certificate not to be valid before given time.
     * The default value is current time if {@code notBefore} is not set.
     *
     * @param val Time when certificate becomes valid.
     * @return The Credential itself.
     */
    public Credential notBefore(Date val) {
        this.notBefore = val;
        return this;
    }

    /**
     * Defines certificate not to be valid after given time.
     * Default value is current time + expires if {@code notAfter} is not set.
     *
     * @param val Time when certificate expires.
     * @return The Credential itself.
     */
    public Credential notAfter(Date val) {
        this.notAfter = val;
        return this;
    }

    /**
     * Defines a sequence of values for x509 key usage extension.<p>
     *
     * Following defaults are used if {@code keyUsages} is not set:<p>
     * CertSign and CRLSign are set for CA certificates.
     * KeyEncipherment and DigitalSignature are set for end-entity certificates with RSA key.
     * KeyEncipherment, DigitalSignature and KeyAgreement are set for end-entity certificates with EC key.
     * DigitalSignature is set for end-entity certificates with Ed25519 or ML-DSA key.
     * KeyEncipherment is set for end-entity certificates with ML-KEM key.
     *
     * @param val List of key usages.
     * @return The Credential itself.
     */
    public Credential keyUsages(List<KeyUsage> val) {
        this.keyUsages = val;
        return this;
    }

    /**
     * Defines an optional list of x509 extended key usages.
     *
     * @param val List of extended key usages.
     * @return The Credential itself.
     */
    public Credential extKeyUsages(List<ExtKeyUsage> val) {
        this.extKeyUsages = val;
        return this;
    }

    /**
     * Defines the issuer Certificate.
     * Self-signed certificate is generated if issuer is not defined.
     *
     * @param val Instance of {@code Credential} that will be used to sign this certificate.
     * @return The Credential itself.
     */
    public Credential issuer(Credential val) {
        this.issuer = val;
        return this;
    }

    /**
     * Defines basic constraints CA attribute.
     * Self-signed certificates are automatically set {@code CA:true}, others default to {@code CA:false}.
     *
     * @param val Value for CA attribute of basic constraints.
     * @return The Credential itself.
     */
    public Credential ca(Boolean val) {
        this.isCa = val;
        return this;
    }

    /**
     * Defines serial number.
     * Default value is a random number. A new random number is used each time the certificate is generated.
     *
     * @param val Value for serial number.
     * @return The Credential itself.
     */
    public Credential serial(BigInteger val) {
        this.serial = val;
        return this;
    }

    /**
     * Defines URI for CRL distribution point extension.
     *
     * @param val URI for CRL distribution point.
     * @return The Credential itself.
     */
    public Credential crlDistributionPointUri(String val) {
        this.crlDistributionPointUri = val;
        return this;
    }

    /**
     * Defines the signature algorithm used by the issuer to sign the certificate.<p>
     * Default value depends on the issuer key: the hash is chosen to be at least as strong as the key.
     * Example: {@code "SHA384withRSA"}.
     *
     * @param val Signature algorithm name.
     * @return The Credential itself.
     */
    public Credential signatureAlgorithm(String val) {
        this.signatureAlgorithm = val;
        return this;
    }

    /**
     * (Re)generate certificate and private key with currently set values.
     *
     * @return The Credential itself.
     */
    public Credential generate()
            throws CertificateException, NoSuchAlgorithmException {

        try {
            // Traverse the certificate hierarchy recursively to ensure issuing CAs have
            // been generated as well.
            if (issuer != null) {
                issuer.ensureGenerated();
            }

            // Use values set by the user, or defaults for values that are not set.
            // Defaults are not stored, so they are chosen again if values are changed and generate() is called again.
            KeyType effectiveKeyType = (keyType != null) ? keyType : KeyType.EC;
            if (issuer == null && isMlKem(effectiveKeyType)) {
                throw new IllegalArgumentException("issuer must be set: ML-KEM key cannot be used to self-sign");
            }
            int effectiveKeySize = (keySize != 0) ? keySize : defaultKeySize(effectiveKeyType);
            boolean effectiveIsCa = (isCa != null) ? isCa : (issuer == null);
            List<KeyUsage> effectiveKeyUsages = !keyUsages.isEmpty() ? keyUsages
                    : defaultKeyUsages(effectiveKeyType, effectiveIsCa);
            BigInteger effectiveSerial = (serial != null) ? serial : randomSerial();
            Duration effectiveExpires = (expires != null) ? expires : Duration.of(365, ChronoUnit.DAYS);

            keyPair = newKeyPair(effectiveKeyType, effectiveKeySize);

            // Calculate the validity dates according to given values and current time.
            Date effectiveNotBefore;
            Date effectiveNotAfter;
            if (notBefore != null) {
                effectiveNotBefore = notBefore;
            } else {
                effectiveNotBefore = new Date(); // Now.
            }

            if (notAfter != null) {
                effectiveNotAfter = notAfter;
            } else {
                effectiveNotAfter = Date.from(effectiveNotBefore.toInstant().plus(effectiveExpires));
            }

            // In theory subject could be empty but did not find a way to allow empty X500Name in Bouncy Castle.
            if (subject == null) {
                throw new IllegalArgumentException("subject name must be set");
            }

            X500Name effectiveIssuer;
            ContentSigner signer;

            if (issuer == null) {
                effectiveIssuer = subject;
                signer = contentSigner(keyPair, signatureAlgorithm);
            } else {
                effectiveIssuer = issuer.subject;
                signer = contentSigner(issuer.keyPair, signatureAlgorithm);
            }

            JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                    effectiveIssuer,
                    effectiveSerial,
                    effectiveNotBefore,
                    effectiveNotAfter,
                    subject,
                    keyPair.getPublic());

            JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
            PublicKey akiKey = (issuer != null) ? issuer.keyPair.getPublic() : keyPair.getPublic();
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(effectiveIsCa))
                    .addExtension(Extension.subjectKeyIdentifier, false,
                            utils.createSubjectKeyIdentifier(keyPair.getPublic()))
                    .addExtension(Extension.authorityKeyIdentifier, false,
                            utils.createAuthorityKeyIdentifier(akiKey))
                    .addExtension(Extension.keyUsage, true, new org.bouncycastle.asn1.x509.KeyUsage(
                            effectiveKeyUsages.stream().collect(Collectors.summingInt(KeyUsage::getValue))));

            if (subjectAltNames != null) {
                // If subject could be null, subjectAltName would be set critical.
                // But did not find a way to set empty subject in Bouncy Castle, so subject == null is never true.
                builder.addExtension(Extension.subjectAlternativeName, subject == null, subjectAltNames);
            }

            if (!extKeyUsages.isEmpty()) {
                builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(
                        extKeyUsages.stream().map(ExtKeyUsage::getValue).toArray(KeyPurposeId[]::new)));
            }

            if (crlDistributionPointUri != null) {
                DistributionPointName dp = new DistributionPointName(new GeneralNames(new GeneralName(
                        GeneralName.uniformResourceIdentifier, crlDistributionPointUri)));
                builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(
                        new DistributionPoint[] { new DistributionPoint(dp, null, null) }));
            }

            certificate = new JcaX509CertificateConverter().setProvider(BC_PROVIDER)
                    .getCertificate(builder.build(signer));
        } catch (CertIOException | OperatorCreationException e) {
            throw new CertificateException(e.toString());
        }

        return this;
    }

    /**
     * Returns PEM block containing X509 certificate.
     * To get PEM bundle including certificate chain see {@link #getCertificatesAsPem}.
     *
     * @return String containing the certificate as PEM.
     */
    public String getCertificateAsPem() throws CertificateException, NoSuchAlgorithmException, IOException {
        ensureGenerated();

        StringWriter writer = new StringWriter();
        JcaPEMWriter pemWriter = new JcaPEMWriter(writer);
        pemWriter.writeObject(certificate);
        pemWriter.flush();
        pemWriter.close();

        return writer.toString();
    }

    /**
     * Returns PEM bundle containing X509 certificate and its chain (if any).
     *
     * @return String containing PEM bundle.
     */
    public String getCertificatesAsPem() throws CertificateException, NoSuchAlgorithmException, IOException {
        ensureGenerated();

        StringWriter writer = new StringWriter();
        JcaPEMWriter pemWriter = new JcaPEMWriter(writer);
        for (Certificate c : getChain()) {
            pemWriter.writeObject(c);
        }
        pemWriter.flush();
        pemWriter.close();

        return writer.toString();
    }

    /**
     * Returns PEM block containing private key in PKCS8 format.
     *
     * @return String containing the private key.
     */
    public String getPrivateKeyAsPem()
            throws IOException, CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        StringWriter writer = new StringWriter();
        JcaPEMWriter pemWriter = new JcaPEMWriter(writer);
        pemWriter.writeObject(new JcaPKCS8Generator(keyPair.getPrivate(), null));
        pemWriter.flush();
        pemWriter.close();

        return writer.toString();
    }

    /**
     * Writes X509 certificate to a file as PEM block.
     * To write PEM bundle including certificate chain see {@link #writeCertificatesAsPem}.
     *
     * @param out Path to write the PEM file to.
     * @return The Credential itself.
     */
    public Credential writeCertificateAsPem(Path out)
            throws IOException, CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        try (BufferedWriter writer = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
            JcaPEMWriter pemWriter = new JcaPEMWriter(writer);
            pemWriter.writeObject(certificate);
            pemWriter.flush();
            pemWriter.close();
        }

        return this;
    }

    /**
     * Writes PEM bundle containing X509 certificate and its chain (if any).
     *
     * @param out Path to write the PEM file to.
     * @return The Credential itself.
     */
    public Credential writeCertificatesAsPem(Path out)
            throws IOException, CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        try (BufferedWriter writer = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
            JcaPEMWriter pemWriter = new JcaPEMWriter(writer);
            for (Certificate c : getChain()) {
                pemWriter.writeObject(c);
            }
            pemWriter.flush();
            pemWriter.close();
        }

        return this;
    }

    /**
     * Writes private key in PKCS8 format to a file as PEM block.
     *
     * @param out Path to write the PEM file to.
     * @return The Credential itself.
     */
    public Credential writePrivateKeyAsPem(Path out) throws IOException, CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        try (BufferedWriter writer = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
            JcaPEMWriter pemWriter = new JcaPEMWriter(writer);
            pemWriter.writeObject(new JcaPKCS8Generator(keyPair.getPrivate(), null));
            pemWriter.flush();
            pemWriter.close();
        }

        return this;
    }

    /**
     * Returns certificate.
     * To get certificate including certificate chain see {@link #getCertificates}
     *
     * @return Certificate.
     */
    public Certificate getCertificate() throws CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        return certificate;
    }

    /**
     * Returns certificate and its chain (if any).
     *
     * @return Array of certificates.
     */
    public Certificate[] getCertificates()
            throws CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        return getChain();
    }

    /**
     * Returns certificate.
     *
     * @return Certificate as {@code X509Certificate}.
     */
    public X509Certificate getX509Certificate() throws CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        return (X509Certificate) certificate;
    }

    /**
     * Returns certificate and its chain (if any).
     *
     * @return Array of certificates as {@code X509Certificate}.
     */
    public X509Certificate[] getX509Certificates() throws CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        return Arrays.stream(getChain()).map(c -> (X509Certificate) c).toArray(X509Certificate[]::new);
    }

    /**
     * Returns private key.
     *
     * @return Private key.
     */
    public PrivateKey getPrivateKey() throws CertificateException, NoSuchAlgorithmException {
        ensureGenerated();

        return keyPair.getPrivate();
    }


    // Generates certificate and key pair unless they have been already generated.
    protected void ensureGenerated()
            throws CertificateException, NoSuchAlgorithmException {
        if (certificate == null || keyPair == null) {
            generate();
        }
    }

    // Returns random positive serial number with 128 bits of randomness.
    private static BigInteger randomSerial() {
        return new BigInteger(128, new SecureRandom()).add(BigInteger.ONE);
    }

    // Returns default key size for given key type.
    private static int defaultKeySize(KeyType keyType) {
        switch (keyType) {
            case EC:
                return 384;
            case RSA:
                return 3072;
            case ED25519:
                return 255;
            default:
                return 0; // Key size is not used.
        }
    }

    // Returns default key usages for given key type.
    private static List<KeyUsage> defaultKeyUsages(KeyType keyType, boolean isCa) {
        if (isCa) {
            return Arrays.asList(KeyUsage.KEY_CERT_SIGN, KeyUsage.CRL_SIGN);
        } else if (keyType == KeyType.EC) {
            // https://github.com/openjdk/jdk/blob/0530f4e517be5d5b3ff10be8a0764e564f068c06/src/java.base/share/classes/sun/security/ssl/X509KeyManagerImpl.java#L604-L618
            return Arrays.asList(KeyUsage.KEY_ENCIPHERMENT, KeyUsage.DIGITAL_SIGNATURE, KeyUsage.KEY_AGREEMENT);
        } else if (keyType == KeyType.ED25519 || isMlDsa(keyType)) {
            // Ed25519 and ML-DSA are signature-only algorithms.
            return Arrays.asList(KeyUsage.DIGITAL_SIGNATURE);
        } else if (isMlKem(keyType)) {
            // ML-KEM is a key encapsulation algorithm.
            return Arrays.asList(KeyUsage.KEY_ENCIPHERMENT);
        } else {
            return Arrays.asList(KeyUsage.KEY_ENCIPHERMENT, KeyUsage.DIGITAL_SIGNATURE);
        }
    }

    // Returns new key pair.
    private static KeyPair newKeyPair(KeyType keyType, int keySize) throws NoSuchAlgorithmException {
        if (isMlDsa(keyType) || isMlKem(keyType)) {
            // The parameter set is selected by the algorithm name, e.g. "ML-DSA-87" or "ML-KEM-1024".
            String algorithm = keyType.name().replace('_', '-');
            if (keySize != 0) {
                throw new IllegalArgumentException("key size is not used for " + algorithm);
            }
            return KeyPairGenerator.getInstance(algorithm, BC_PROVIDER).generateKeyPair();
        }

        KeyPairGenerator keyGen;
        keyGen = KeyPairGenerator.getInstance(keyType.name());
        SecureRandom prng = new SecureRandom();
        keyGen.initialize(keySize, prng);
        return keyGen.genKeyPair();
    }

    // Return preferred signature algorithm for given key.
    protected static String signatureAlgorithm(PublicKey pub) {
        switch (pub.getAlgorithm()) {
            case "EC":
                EllipticCurve curve = ((ECPublicKey) pub).getParams().getCurve();
                switch (curve.getField().getFieldSize()) {
                    case 224:
                    case 256:
                        return "SHA256withECDSA";
                    case 384:
                        return "SHA384withECDSA";
                    case 521:
                        return "SHA512withECDSA";
                    default:
                        throw new IllegalArgumentException("unknown elliptic curve: " + curve);
                }
            case "RSA":
                // Use hash that is at least as strong as the key (NIST SP 800-57).
                int bits = ((RSAPublicKey) pub).getModulus().bitLength();
                if (bits >= 15360) {
                    return "SHA512WithRSAEncryption";
                } else if (bits >= 7680) {
                    return "SHA384WithRSAEncryption";
                }
                return "SHA256WithRSAEncryption";
            case "EdDSA":
                return "Ed25519";
            case "ML-DSA-44":
            case "ML-DSA-65":
            case "ML-DSA-87":
                return pub.getAlgorithm();
            default:
                throw new UnsupportedOperationException("unsupported private key algorithm: " + pub.getAlgorithm());
        }
    }

    // Returns content signer for signing certificates and CRLs with given key pair.
    // If algorithm is null, the preferred signature algorithm for the key is used.
    static ContentSigner contentSigner(KeyPair signingKeyPair, String algorithm) throws OperatorCreationException {
        if (algorithm == null) {
            algorithm = signatureAlgorithm(signingKeyPair.getPublic());
        }
        JcaContentSignerBuilder builder = new JcaContentSignerBuilder(algorithm);
        if (isMlDsa(signingKeyPair.getPublic())) {
            builder.setProvider(BC_PROVIDER);
        }
        return builder.build(signingKeyPair.getPrivate());
    }

    // Returns true if key type is ML-DSA.
    private static boolean isMlDsa(KeyType keyType) {
        return keyType == KeyType.ML_DSA_44 || keyType == KeyType.ML_DSA_65 || keyType == KeyType.ML_DSA_87;
    }

    // Returns true if key type is ML-KEM.
    private static boolean isMlKem(KeyType keyType) {
        return keyType == KeyType.ML_KEM_512 || keyType == KeyType.ML_KEM_768 || keyType == KeyType.ML_KEM_1024;
    }

    // Returns true if public key is ML-DSA.
    private static boolean isMlDsa(PublicKey pub) {
        switch (pub.getAlgorithm()) {
            case "ML-DSA-44":
            case "ML-DSA-65":
            case "ML-DSA-87":
                return true;
            default:
                return false;
        }
    }

    // Parse string-based subject alt names into GeneralNames.
    private static GeneralNames asGeneralNames(List<String> sans) {
        List<GeneralName> altNames = new ArrayList<>();
        for (String name : sans) {

            // Parse type and value.
            int separatorPos = name.indexOf(":");
            if (separatorPos == -1) {
                throw new IllegalArgumentException("cannot parse " + name
                        + ": all subjectAltNames must be of format: DNS:www.example.com, IP:1.2.3.4, URI:https://www.example.com");
            }
            String type = name.substring(0, separatorPos);
            String value = name.substring(separatorPos + 1);

            // Convert to GeneralName.
            switch (type) {
                case "DNS":
                    altNames.add(new GeneralName(GeneralName.dNSName, value));
                    break;
                case "IP":
                    altNames.add(new GeneralName(GeneralName.iPAddress, value));
                    break;
                case "URI":
                    altNames.add(new GeneralName(GeneralName.uniformResourceIdentifier, value));
                    break;
                default:
                    break;
            }
        }

        if (altNames.isEmpty()) {
            throw new IllegalArgumentException(
                    "subjectAltNames must be of format: DNS:www.example.com, IP:1.2.3.4, URI:https://www.example.com");
        }

        return GeneralNames.getInstance(new DERSequence(altNames.toArray(new GeneralName[0])));
    }

    // Returns certificate and issuing chain certificates up to but not including root CA.
    private Certificate[] getChain() {
        List<Certificate> chain = new ArrayList<>();

        // Add the certificate itself.
        chain.add(certificate);

        // Add chain.
        Credential parent = issuer;
        while (parent != null && parent.issuer != null) {
            chain.add(parent.certificate);
            parent = parent.issuer;
        }

        return chain.toArray(new Certificate[0]);
    }
}
