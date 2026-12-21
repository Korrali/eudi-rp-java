package com.korrali.eudirp.presentation;

/**
 * Whether a presentation must carry a verified Key Binding JWT.
 *
 * <p>{@link #REQUIRED} is the default and the only safe choice for identity credentials: without
 * key binding, a copied credential can be replayed. {@link #VERIFY_IF_PRESENT} exists for
 * credentials that are issued without holder binding; a KB-JWT that <em>is</em> present is still
 * fully verified.
 */
public enum KeyBindingPolicy {
    REQUIRED,
    VERIFY_IF_PRESENT
}
