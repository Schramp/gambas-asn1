package io.github.schramp.gambasasn1.wire.spec;

/**
 * Capability the runtime's decoders pass to the factories of content of a
 * newer schema version ({@link EnumUnknown}, {@link Asn1Choice.UnknownExtension}).
 * Such content is an unsupported extension (X.680 §52.1): only the decoders
 * create it, and no encoder writes it. The factories are public because the
 * decoders live in other packages, so they take this key instead.
 *
 * <p>{@link #get()} checks its caller once, when a decoder class initializes
 * its key, and refuses any class outside the runtime; the factories then only
 * check that a key was passed, with no stack walk per decoded item.
 */
public final class RuntimeKey {
    private static final String RUNTIME = "io.github.schramp.gambasasn1.wire";
    private static final RuntimeKey KEY = new RuntimeKey();

    private RuntimeKey() {
    }

    /**
     * The key, for a runtime class to keep in a static field.
     *
     * @return the key
     * @throws UnsupportedOperationException when called from outside the runtime
     */
    public static RuntimeKey get() {
        Class<?> caller = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE).getCallerClass();
        String pkg = caller.getPackageName();
        if (!pkg.equals(RUNTIME) && !pkg.startsWith(RUNTIME + ".")) {
            throw new UnsupportedOperationException(
                    "RuntimeKey: content of a newer schema version is created by the decoders only");
        }
        return KEY;
    }

    /**
     * Throws unless {@code key} is the runtime's key.
     *
     * @param key  the key the factory was given
     * @param what the factory's name, for the message
     */
    static void require(RuntimeKey key, String what) {
        if (key != KEY) {
            throw new UnsupportedOperationException(what
                    + ": content of a newer schema version is created by the decoders only");
        }
    }
}
