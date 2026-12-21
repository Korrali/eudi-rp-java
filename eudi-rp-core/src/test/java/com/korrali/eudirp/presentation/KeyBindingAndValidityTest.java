package com.korrali.eudirp.presentation;

import com.korrali.eudirp.cert.RpKeyMaterial;
import com.korrali.eudirp.cert.support.TestCertificates;
import com.korrali.eudirp.presentation.support.TestSdJwtVc;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Replay protection (Key Binding JWT) and credential validity-period checks. Every rejection case
 * here is a presentation an attacker or a buggy wallet could realistically send.
 */
class KeyBindingAndValidityTest {

    private static final String ISSUER = "https://issuer.example.org";
    private static final String VCT = "https://credentials.example.com/identity_credential";
    private static final List<TestSdJwtVc.ClaimToDisclose> CLAIMS = List.of(
            new TestSdJwtVc.ClaimToDisclose("given_name", "Ada"),
            new TestSdJwtVc.ClaimToDisclose("family_name", "Lovelace"));

    private DcqlCredentialQuery query;
    private SignedPresentationRequest request;
    private RSAPrivateKey issuerPrivateKey;
    private PresentationResponseVerifier verifier;
    private ECKey holderKey;

    @BeforeEach
    void setUp(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("declared-attributes.txt");
        Files.writeString(file, "given_name\nfamily_name");
        DeclaredAttributeSet declared = new LocalRegistrationMetadataProvider(file).declaredAttributes();

        TestCertificates.IssuedCertificate rpCa = TestCertificates.selfSignedCa("Test RP Access CA");
        Instant now = Instant.now();
        TestCertificates.IssuedCertificate rpLeaf = TestCertificates.leaf(
                rpCa, "rp.example.org", now.minus(1, ChronoUnit.DAYS), now.plus(365, ChronoUnit.DAYS));
        RpKeyMaterial rpKey = new RpKeyMaterial(rpLeaf.privateKey(), rpLeaf.certificate(), List.of(rpCa.certificate()));

        query = new DcqlCredentialQuery("my_credential", CredentialFormat.SD_JWT_VC, List.of(VCT),
                List.of(declared.claim("given_name"), declared.claim("family_name")));
        request = new PresentationRequestBuilder(rpKey, declared)
                .credential(query)
                .responseUri("https://rp.example.org/wallet/direct_post")
                .state("state-1")
                .build();

        TestCertificates.IssuedCertificate issuerCa = TestCertificates.selfSignedCa("Test Credential Issuer");
        issuerPrivateKey = (RSAPrivateKey) issuerCa.privateKey();
        RSAPublicKey issuerPublicKey = (RSAPublicKey) issuerCa.certificate().getPublicKey();
        verifier = new PresentationResponseVerifier(jwt -> new RSASSAVerifier(issuerPublicKey));
        holderKey = TestSdJwtVc.newHolderKey();
    }

    private List<VerifiedPresentation> verify(String presentation) throws Exception {
        return verifier.verify(new AuthorizationResponse(
                java.util.Map.of("my_credential", List.of(presentation)), "state-1"), request, List.of(query));
    }

    private String keyBound(String nonce, String audience, Instant iat) throws Exception {
        return TestSdJwtVc.buildWithKeyBinding(issuerPrivateKey, ISSUER, VCT, CLAIMS, holderKey, nonce, audience, iat);
    }

    @Test
    void acceptsACorrectlyKeyBoundPresentation() throws Exception {
        List<VerifiedPresentation> results = verify(keyBound(request.nonce(), request.clientId(), Instant.now()));
        assertThat(results.get(0).disclosedClaims()).containsEntry("given_name", "Ada");
    }

    @Test
    void rejectsAPresentationWithoutKeyBindingByDefault() throws Exception {
        String unbound = TestSdJwtVc.build(issuerPrivateKey, ISSUER, VCT, CLAIMS,
                TestSdJwtVc.Options.holderBound(holderKey));
        assertThatThrownBy(() -> verify(unbound))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("no Key Binding JWT");
    }

    @Test
    void verifyIfPresentPolicyAcceptsACredentialIssuedWithoutHolderBinding() throws Exception {
        TestCertificates.IssuedCertificate issuerCa = TestCertificates.selfSignedCa("Unbound Issuer");
        String unbound = TestSdJwtVc.build((RSAPrivateKey) issuerCa.privateKey(), ISSUER, VCT, CLAIMS);
        PresentationResponseVerifier lenient = new PresentationResponseVerifier(
                jwt -> new RSASSAVerifier((RSAPublicKey) issuerCa.certificate().getPublicKey()),
                KeyBindingPolicy.VERIFY_IF_PRESENT);
        var results = lenient.verify(new AuthorizationResponse(
                java.util.Map.of("my_credential", List.of(unbound)), "state-1"), request, List.of(query));
        assertThat(results).hasSize(1);
    }

    @Test
    void rejectsAReplayedPresentationMadeForADifferentNonce() throws Exception {
        assertThatThrownBy(() -> verify(keyBound("nonce-from-an-earlier-session", request.clientId(), Instant.now())))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("nonce");
    }

    @Test
    void rejectsAPresentationMadeForADifferentRelyingParty() throws Exception {
        assertThatThrownBy(() -> verify(keyBound(request.nonce(), "x509_hash:some-other-rp", Instant.now())))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("aud");
    }

    @Test
    void rejectsAStaleKeyBindingJwt() throws Exception {
        assertThatThrownBy(() -> verify(keyBound(request.nonce(), request.clientId(), Instant.now().minus(1, ChronoUnit.HOURS))))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("too old");
    }

    @Test
    void rejectsAKeyBindingJwtFromTheFuture() throws Exception {
        assertThatThrownBy(() -> verify(keyBound(request.nonce(), request.clientId(), Instant.now().plus(10, ChronoUnit.MINUTES))))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("future");
    }

    @Test
    void rejectsAKeyBindingJwtSignedByAKeyOtherThanTheHolders() throws Exception {
        String sdJwt = TestSdJwtVc.build(issuerPrivateKey, ISSUER, VCT, CLAIMS, TestSdJwtVc.Options.holderBound(holderKey));
        String forged = sdJwt + TestSdJwtVc.keyBindingJwt(TestSdJwtVc.newHolderKey(), sdJwt,
                request.nonce(), request.clientId(), Instant.now());
        assertThatThrownBy(() -> verify(forged))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("signature");
    }

    @Test
    void rejectsDisclosuresRemovedAfterTheHolderSigned() throws Exception {
        String full = keyBound(request.nonce(), request.clientId(), Instant.now());
        String[] parts = full.split("~", -1);
        // drop the second disclosure, keep the original KB-JWT: sd_hash no longer matches
        String tampered = parts[0] + "~" + parts[1] + "~" + parts[parts.length - 1];
        assertThatThrownBy(() -> verify(tampered))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("sd_hash");
    }

    @Test
    void rejectsAKeyBindingJwtWithTheWrongTypHeader() throws Exception {
        String sdJwt = TestSdJwtVc.build(issuerPrivateKey, ISSUER, VCT, CLAIMS, TestSdJwtVc.Options.holderBound(holderKey));
        com.nimbusds.jwt.JWTClaimsSet claims = new com.nimbusds.jwt.JWTClaimsSet.Builder()
                .issueTime(new java.util.Date()).audience(request.clientId())
                .claim("nonce", request.nonce()).claim("sd_hash", SdJwtVc.hash(sdJwt, "sha-256")).build();
        com.nimbusds.jwt.SignedJWT kb = new com.nimbusds.jwt.SignedJWT(
                new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.ES256)
                        .type(com.nimbusds.jose.JOSEObjectType.JWT).build(), claims);
        kb.sign(new com.nimbusds.jose.crypto.ECDSASigner(holderKey));
        assertThatThrownBy(() -> verify(sdJwt + kb.serialize()))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("kb+jwt");
    }

    @Test
    void rejectsKeyBindingWhenTheCredentialHasNoHolderKey() throws Exception {
        String sdJwt = TestSdJwtVc.build(issuerPrivateKey, ISSUER, VCT, CLAIMS);
        String withKb = sdJwt + TestSdJwtVc.keyBindingJwt(holderKey, sdJwt, request.nonce(), request.clientId(), Instant.now());
        assertThatThrownBy(() -> verify(withKb))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("cnf");
    }

    @Test
    void rejectsAnExpiredCredential() throws Exception {
        String sdJwt = TestSdJwtVc.build(issuerPrivateKey, ISSUER, VCT, CLAIMS,
                new TestSdJwtVc.Options(holderKey, Instant.now().minus(1, ChronoUnit.DAYS), null));
        String presentation = sdJwt + TestSdJwtVc.keyBindingJwt(holderKey, sdJwt, request.nonce(), request.clientId(), Instant.now());
        assertThatThrownBy(() -> verify(presentation))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void rejectsACredentialThatIsNotYetValid() throws Exception {
        String sdJwt = TestSdJwtVc.build(issuerPrivateKey, ISSUER, VCT, CLAIMS,
                new TestSdJwtVc.Options(holderKey, null, Instant.now().plus(1, ChronoUnit.DAYS)));
        String presentation = sdJwt + TestSdJwtVc.keyBindingJwt(holderKey, sdJwt, request.nonce(), request.clientId(), Instant.now());
        assertThatThrownBy(() -> verify(presentation))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("not yet valid");
    }

    @Test
    void rejectsTheSameDisclosurePresentedTwice() throws Exception {
        String sdJwt = TestSdJwtVc.build(issuerPrivateKey, ISSUER, VCT, CLAIMS, TestSdJwtVc.Options.holderBound(holderKey));
        String[] parts = sdJwt.split("~", -1);
        String duplicated = parts[0] + "~" + parts[1] + "~" + parts[1] + "~";
        String presentation = duplicated + TestSdJwtVc.keyBindingJwt(holderKey, duplicated, request.nonce(), request.clientId(), Instant.now());
        assertThatThrownBy(() -> verify(presentation))
                .isInstanceOf(PresentationVerificationException.class)
                .hasMessageContaining("more than once");
    }
}
