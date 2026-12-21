package com.korrali.eudirp.presentation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Verifies an SD-JWT VC's Key Binding JWT (IETF SD-JWT §4.3 / §7.3): proof that the party
 * presenting the credential holds the private key the issuer bound it to, and that the proof was
 * made for <em>this</em> relying party, for <em>this</em> request, just now.
 *
 * <p>Without this check a relying party accepts any copy of a credential, including one captured
 * from an earlier presentation to someone else — a replay. Checks, in order:
 * <ol>
 *   <li>a KB-JWT is present;</li>
 *   <li>the issuer-signed JWT carries a holder key in {@code cnf.jwk};</li>
 *   <li>the KB-JWT header has {@code typ: kb+jwt};</li>
 *   <li>the KB-JWT signature verifies with that holder key;</li>
 *   <li>{@code nonce} equals the nonce the RP sent in its request;</li>
 *   <li>{@code aud} contains the RP's {@code client_id};</li>
 *   <li>{@code iat} is present, not in the future (beyond clock skew), and not older than the
 *       configured maximum age;</li>
 *   <li>{@code sd_hash} equals the digest of the presented
 *       {@code <Issuer-signed JWT>~<Disclosures>~}, so disclosures cannot be added, removed or
 *       swapped after the holder signed.</li>
 * </ol>
 *
 * <p>Supported holder key types: EC (NIST curves, as Nimbus supports them) and RSA. Other key
 * types are rejected with a clear error rather than skipped.
 */
public final class KeyBindingVerifier {

    public static final Duration DEFAULT_MAX_AGE = Duration.ofMinutes(5);
    public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(60);

    private static final JOSEObjectType KB_JWT_TYPE = new JOSEObjectType("kb+jwt");

    private final Clock clock;
    private final Duration maxAge;
    private final Duration clockSkew;

    public KeyBindingVerifier() {
        this(Clock.systemUTC(), DEFAULT_MAX_AGE, DEFAULT_CLOCK_SKEW);
    }

    public KeyBindingVerifier(Clock clock, Duration maxAge, Duration clockSkew) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.maxAge = Objects.requireNonNull(maxAge, "maxAge");
        this.clockSkew = Objects.requireNonNull(clockSkew, "clockSkew");
    }

    public void verify(SdJwtVc credential, String expectedNonce, String expectedAudience)
            throws PresentationVerificationException {
        String kbCompact = credential.keyBindingJwt().orElseThrow(() -> new PresentationVerificationException(
                "Key binding required but the presentation has no Key Binding JWT"));

        JWK holderKey = holderKey(credential.issuerSignedJwt());

        SignedJWT kbJwt;
        try {
            kbJwt = SignedJWT.parse(kbCompact);
        } catch (ParseException e) {
            throw new PresentationVerificationException("Key Binding JWT did not parse: " + e.getMessage(), e);
        }

        if (!KB_JWT_TYPE.equals(kbJwt.getHeader().getType())) {
            throw new PresentationVerificationException(
                    "Key Binding JWT 'typ' header must be kb+jwt, was " + kbJwt.getHeader().getType());
        }

        try {
            if (!kbJwt.verify(verifierFor(holderKey))) {
                throw new PresentationVerificationException(
                        "Key Binding JWT signature did not verify with the holder key in the credential's cnf");
            }
        } catch (JOSEException e) {
            throw new PresentationVerificationException(
                    "Key Binding JWT signature could not be verified: " + e.getMessage(), e);
        }

        JWTClaimsSet claims;
        try {
            claims = kbJwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new PresentationVerificationException("Key Binding JWT claims did not parse: " + e.getMessage(), e);
        }

        Object nonce = claims.getClaim("nonce");
        if (nonce == null || !nonce.toString().equals(expectedNonce)) {
            throw new PresentationVerificationException("Key Binding JWT nonce does not match the request nonce");
        }

        List<String> audience = claims.getAudience();
        if (audience == null || !audience.contains(expectedAudience)) {
            throw new PresentationVerificationException(
                    "Key Binding JWT aud does not contain this relying party's client_id");
        }

        Date iatDate = claims.getIssueTime();
        if (iatDate == null) {
            throw new PresentationVerificationException("Key Binding JWT has no iat");
        }
        Instant now = clock.instant();
        Instant iat = iatDate.toInstant();
        if (iat.isAfter(now.plus(clockSkew))) {
            throw new PresentationVerificationException("Key Binding JWT iat is in the future");
        }
        if (iat.isBefore(now.minus(maxAge).minus(clockSkew))) {
            throw new PresentationVerificationException(
                    "Key Binding JWT is too old (iat " + iat + ", maximum age " + maxAge + ")");
        }

        Object sdHash = claims.getClaim("sd_hash");
        String expectedSdHash = SdJwtVc.hash(credential.presentedSdJwt(), credential.hashAlgorithm());
        if (sdHash == null || !sdHash.toString().equals(expectedSdHash)) {
            throw new PresentationVerificationException(
                    "Key Binding JWT sd_hash does not match the presented credential and disclosures");
        }
    }

    private static JWK holderKey(SignedJWT issuerSignedJwt) throws PresentationVerificationException {
        try {
            Object cnf = issuerSignedJwt.getJWTClaimsSet().getClaim("cnf");
            if (!(cnf instanceof Map<?, ?> cnfMap) || !(cnfMap.get("jwk") instanceof Map<?, ?> jwkMap)) {
                throw new PresentationVerificationException(
                        "Credential has no holder key (cnf.jwk), so key binding cannot be verified");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> jwkJson = (Map<String, Object>) jwkMap;
            JWK jwk = JWK.parse(jwkJson);
            if (jwk.isPrivate()) {
                throw new PresentationVerificationException("Credential cnf.jwk unexpectedly contains private key material");
            }
            return jwk;
        } catch (ParseException e) {
            throw new PresentationVerificationException("Credential cnf.jwk did not parse: " + e.getMessage(), e);
        }
    }

    private static JWSVerifier verifierFor(JWK key) throws JOSEException, PresentationVerificationException {
        if (key instanceof ECKey ec) {
            return new ECDSAVerifier(ec);
        }
        if (key instanceof RSAKey rsa) {
            return new RSASSAVerifier(rsa);
        }
        throw new PresentationVerificationException("Unsupported holder key type in cnf.jwk: " + key.getKeyType());
    }
}
