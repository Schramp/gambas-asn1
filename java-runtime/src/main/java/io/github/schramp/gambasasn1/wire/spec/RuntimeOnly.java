package io.github.schramp.gambasasn1.wire.spec;

/**
 * Guard for the factories of content of a newer schema version
 * ({@link EnumUnknown}, {@link Asn1Choice.UnknownExtension}). Such content
 * is an unsupported extension (X.680 §52.1): only the runtime's decoders create it, and no
 * encoder writes it. The factories are public because the decoders live in
 * other packages; this check refuses a caller outside the runtime.
 */
final class RuntimeOnly {
    private static final StackWalker WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final String RUNTIME = "io.github.schramp.gambasasn1.wire";

    private RuntimeOnly() {
    }

    /**
     * Throws unless the factory calling this was called from the runtime.
     *
     * @param what the factory's name, for the message
     */
    static void check(String what) {
        Class<?> caller = WALKER.walk(f -> f.skip(2).findFirst())
                .map(StackWalker.StackFrame::getDeclaringClass).orElse(null);
        String pkg = caller == null ? "" : caller.getPackageName();
        if (!pkg.equals(RUNTIME) && !pkg.startsWith(RUNTIME + ".")) {
            throw new UnsupportedOperationException(what
                    + ": content of a newer schema version is created by the decoders only");
        }
    }
}
