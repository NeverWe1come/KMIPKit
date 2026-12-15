package io.github.kmipkit.agility;

/**
 * The options of {@link Guard#verifyDual(io.github.kmipkit.Client, byte[],
 * java.util.List, VerifyOptions)}. What each accepts is less than two good
 * signatures of two sound keys.
 *
 * @param oneIsEnough for a verifier that does not know one of the
 *     algorithms; who can forge either can forge the whole
 * @param acceptDenied a signature counts although the policies refuse its
 *     key or its parameters today, or none is in force
 * @param withoutPrivateKey also if the server does not say the private key,
 *     as of a public key imported alone; then nobody says that it is
 *     <em>Compromised</em>
 */
public record VerifyOptions(boolean oneIsEnough, boolean acceptDenied, boolean withoutPrivateKey) {
    /** None of them: both signatures are valid, of keys the policies allow. */
    public VerifyOptions() {
        this(false, false, false);
    }

    /**
     * The same, with this {@link #oneIsEnough()}.
     *
     * @param enough whether one is
     * @return the options
     */
    public VerifyOptions oneIsEnough(boolean enough) {
        return new VerifyOptions(enough, acceptDenied, withoutPrivateKey);
    }

    /**
     * The same, with this {@link #acceptDenied()}.
     *
     * @param accept whether they count
     * @return the options
     */
    public VerifyOptions acceptDenied(boolean accept) {
        return new VerifyOptions(oneIsEnough, accept, withoutPrivateKey);
    }

    /**
     * The same, with this {@link #withoutPrivateKey()}.
     *
     * @param without whether it may be missing
     * @return the options
     */
    public VerifyOptions withoutPrivateKey(boolean without) {
        return new VerifyOptions(oneIsEnough, acceptDenied, without);
    }
}
