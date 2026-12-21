package com.korrali.eudirp.presentation.support;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.security.MessageDigest;
import java.security.interfaces.RSAPrivateKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Builds a real, signed SD-JWT VC presentation string for tests — not a mock of the format. */
public final class TestSdJwtVc {

    private TestSdJwtVc() {
    }

    public record ClaimToDisclose(String name, Object value) {
    }

    /** Optional extras for a test credential: holder key ({@code cnf.jwk}), validity times. */
    public record Options(com.nimbusds.jose.jwk.ECKey holderKey, java.time.Instant exp, java.time.Instant nbf) {
        public static Options none() {
            return new Options(null, null, null);
        }

        public static Options holderBound(com.nimbusds.jose.jwk.ECKey holderKey) {
            return new Options(holderKey, null, null);
        }
    }

    public static String build(RSAPrivateKey issuerKey, String issuer, String vct, List<ClaimToDisclose> claims) throws Exception {
        return build(issuerKey, issuer, vct, claims, Options.none());
    }

    /**
     * Builds a holder-bound credential and appends a real Key Binding JWT signed by
     * {@code holderKey}, bound to {@code nonce} and {@code audience}, issued at {@code iat}.
     */
    public static String buildWithKeyBinding(RSAPrivateKey issuerKey, String issuer, String vct, List<ClaimToDisclose> claims,
                                             com.nimbusds.jose.jwk.ECKey holderKey, String nonce, String audience,
                                             java.time.Instant iat) throws Exception {
        String sdJwt = build(issuerKey, issuer, vct, claims, Options.holderBound(holderKey));
        return sdJwt + keyBindingJwt(holderKey, sdJwt, nonce, audience, iat);
    }

    /** A Key Binding JWT over {@code presentedSdJwt} (which must end with '~'). */
    public static String keyBindingJwt(com.nimbusds.jose.jwk.ECKey holderKey, String presentedSdJwt, String nonce,
                                       String audience, java.time.Instant iat) throws Exception {
        JWTClaimsSet kbClaims = new JWTClaimsSet.Builder()
                .issueTime(java.util.Date.from(iat))
                .audience(audience)
                .claim("nonce", nonce)
                .claim("sd_hash", sha256(presentedSdJwt))
                .build();
        JWSHeader kbHeader = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new com.nimbusds.jose.JOSEObjectType("kb+jwt")).build();
        SignedJWT kb = new SignedJWT(kbHeader, kbClaims);
        kb.sign(new com.nimbusds.jose.crypto.ECDSASigner(holderKey));
        return kb.serialize();
    }

    public static com.nimbusds.jose.jwk.ECKey newHolderKey() throws Exception {
        return new com.nimbusds.jose.jwk.gen.ECKeyGenerator(com.nimbusds.jose.jwk.Curve.P_256).generate();
    }

    public static String build(RSAPrivateKey issuerKey, String issuer, String vct, List<ClaimToDisclose> claims,
                               Options options) throws Exception {
        List<String> disclosures = new ArrayList<>();
        List<String> digests = new ArrayList<>();
        int salt = 1;
        for (ClaimToDisclose claim : claims) {
            String disclosureJson = "[\"salt-" + (salt++) + "\",\"" + claim.name() + "\","
                    + toJsonValue(claim.value()) + "]";
            String disclosureB64 = Base64URL.encode(disclosureJson.getBytes(StandardCharsets.UTF_8)).toString();
            disclosures.add(disclosureB64);
            digests.add(sha256(disclosureB64));
        }

        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .claim("vct", vct)
                .claim("_sd_alg", "sha-256")
                .claim("_sd", digests);
        if (options.holderKey() != null) {
            claimsBuilder.claim("cnf", Map.of("jwk", options.holderKey().toPublicJWK().toJSONObject()));
        }
        if (options.exp() != null) {
            claimsBuilder.expirationTime(java.util.Date.from(options.exp()));
        }
        if (options.nbf() != null) {
            claimsBuilder.notBeforeTime(java.util.Date.from(options.nbf()));
        }
        JWTClaimsSet claimsSet = claimsBuilder.build();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(com.nimbusds.jose.JOSEObjectType.JWT).build();
        SignedJWT jwt = new SignedJWT(header, claimsSet);
        jwt.sign(new RSASSASigner(issuerKey));

        StringBuilder presentation = new StringBuilder(jwt.serialize());
        for (String disclosure : disclosures) {
            presentation.append('~').append(disclosure);
        }
        presentation.append('~'); // no key-binding JWT
        return presentation.toString();
    }

    private static String toJsonValue(Object value) {
        if (value instanceof String s) {
            return "\"" + s.replace("\"", "\\\"") + "\"";
        }
        return String.valueOf(value);
    }

    private static String sha256(String input) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.US_ASCII));
        return Base64URL.encode(hash).toString();
    }
}
