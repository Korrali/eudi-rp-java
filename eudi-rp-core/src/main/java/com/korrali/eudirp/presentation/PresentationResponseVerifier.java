package com.korrali.eudirp.presentation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.JWTClaimsSet;

import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Objects;

/**
 * Verifies a wallet's {@link AuthorizationResponse} against the original {@link SignedPresentationRequest}
 * and the DCQL credential queries that were sent: {@code state} matches, every requested credential
 * id has at least one presentation, each presentation's issuer signature verifies (via the supplied
 * {@link IssuerSignatureVerifierResolver}), the credential is within its validity period
 * ({@code exp}/{@code nbf}/{@code iat}), key binding is verified per {@link KeyBindingPolicy} (nonce
 * and audience bound to the original request — see {@link KeyBindingVerifier}), and disclosed claims
 * are resolved (DESIGN.md §1).
 */
public final class PresentationResponseVerifier {

    private final IssuerSignatureVerifierResolver issuerSignatureVerifierResolver;
    private final KeyBindingPolicy keyBindingPolicy;
    private final KeyBindingVerifier keyBindingVerifier;
    private final Clock clock;
    private final Duration clockSkew;

    /** Key binding {@link KeyBindingPolicy#REQUIRED}, system clock, default clock skew. */
    public PresentationResponseVerifier(IssuerSignatureVerifierResolver issuerSignatureVerifierResolver) {
        this(issuerSignatureVerifierResolver, KeyBindingPolicy.REQUIRED);
    }

    public PresentationResponseVerifier(IssuerSignatureVerifierResolver issuerSignatureVerifierResolver,
                                        KeyBindingPolicy keyBindingPolicy) {
        this(issuerSignatureVerifierResolver, keyBindingPolicy, new KeyBindingVerifier(), Clock.systemUTC(),
                KeyBindingVerifier.DEFAULT_CLOCK_SKEW);
    }

    public PresentationResponseVerifier(IssuerSignatureVerifierResolver issuerSignatureVerifierResolver,
                                        KeyBindingPolicy keyBindingPolicy, KeyBindingVerifier keyBindingVerifier,
                                        Clock clock, Duration clockSkew) {
        this.issuerSignatureVerifierResolver = Objects.requireNonNull(issuerSignatureVerifierResolver, "issuerSignatureVerifierResolver");
        this.keyBindingPolicy = Objects.requireNonNull(keyBindingPolicy, "keyBindingPolicy");
        this.keyBindingVerifier = Objects.requireNonNull(keyBindingVerifier, "keyBindingVerifier");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.clockSkew = Objects.requireNonNull(clockSkew, "clockSkew");
    }

    public List<VerifiedPresentation> verify(AuthorizationResponse response, SignedPresentationRequest originalRequest,
                                              List<DcqlCredentialQuery> queries) throws PresentationVerificationException {
        if (!Objects.equals(response.state(), originalRequest.state())) {
            throw new PresentationVerificationException("state in response does not match the original request");
        }

        List<VerifiedPresentation> results = new ArrayList<>();
        for (DcqlCredentialQuery query : queries) {
            List<String> presentations = response.vpToken().get(query.id());
            if (presentations == null || presentations.isEmpty()) {
                throw new PresentationVerificationException(
                        "No presentation returned for requested credential id '" + query.id() + "'");
            }
            for (String presentation : presentations) {
                results.add(verifyOne(presentation, query, originalRequest));
            }
        }
        return results;
    }

    private VerifiedPresentation verifyOne(String presentation, DcqlCredentialQuery query,
                                           SignedPresentationRequest originalRequest) throws PresentationVerificationException {
        SdJwtVc sdJwtVc = SdJwtVc.parse(presentation);

        try {
            var verifier = issuerSignatureVerifierResolver.resolve(sdJwtVc.issuerSignedJwt());
            if (!sdJwtVc.issuerSignedJwt().verify(verifier)) {
                throw new PresentationVerificationException(
                        "Issuer signature did not verify for credential '" + query.id() + "'");
            }
        } catch (JOSEException e) {
            throw new PresentationVerificationException(
                    "Issuer signature verification failed for credential '" + query.id() + "': " + e.getMessage(), e);
        }

        checkValidityPeriod(sdJwtVc, query.id());

        if (keyBindingPolicy == KeyBindingPolicy.REQUIRED || sdJwtVc.keyBindingJwt().isPresent()) {
            keyBindingVerifier.verify(sdJwtVc, originalRequest.nonce(), originalRequest.clientId());
        }

        var disclosedClaims = sdJwtVc.resolveDisclosedClaims();
        Object vct = disclosedClaims.get("vct");
        if (vct != null && !query.vctValues().isEmpty() && !query.vctValues().contains(vct.toString())) {
            throw new PresentationVerificationException(
                    "Credential '" + query.id() + "' has vct '" + vct + "' which was not one of the requested values " + query.vctValues());
        }

        return new VerifiedPresentation(query.id(), CredentialFormat.SD_JWT_VC, disclosedClaims);
    }

    private void checkValidityPeriod(SdJwtVc sdJwtVc, String credentialId) throws PresentationVerificationException {
        JWTClaimsSet claims;
        try {
            claims = sdJwtVc.issuerSignedJwt().getJWTClaimsSet();
        } catch (ParseException e) {
            throw new PresentationVerificationException("Failed to read issuer JWT claims: " + e.getMessage(), e);
        }
        Instant now = clock.instant();
        Date exp = claims.getExpirationTime();
        if (exp != null && !exp.toInstant().plus(clockSkew).isAfter(now)) {
            throw new PresentationVerificationException("Credential '" + credentialId + "' has expired (exp " + exp.toInstant() + ")");
        }
        Date nbf = claims.getNotBeforeTime();
        if (nbf != null && nbf.toInstant().isAfter(now.plus(clockSkew))) {
            throw new PresentationVerificationException("Credential '" + credentialId + "' is not yet valid (nbf " + nbf.toInstant() + ")");
        }
        Date iat = claims.getIssueTime();
        if (iat != null && iat.toInstant().isAfter(now.plus(clockSkew))) {
            throw new PresentationVerificationException("Credential '" + credentialId + "' has an issue time in the future");
        }
    }
}
