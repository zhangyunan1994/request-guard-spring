package io.github.zhangyunan1994.requestguard.core;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;

public final class TextDecoders {

    private static final int MAX_DECODE_ROUNDS = 3;

    private TextDecoders() {
    }

    public static String stripNulls(String text) {
        if (text.indexOf('\0') < 0) {
            return text;
        }
        return text.replace("\0", "");
    }

    /**
     * Decodes percent-encoded text until it stops changing, so double/triple
     * encoding (%2527 -> %27 -> ') is still visible to the rule engine.
     */
    public static String urlDecodeRecursive(String text, boolean plusAsSpace) {
        String current = text;
        for (int i = 0; i < MAX_DECODE_ROUNDS; i++) {
            String next = urlDecode(current, plusAsSpace);
            if (next.equals(current)) {
                break;
            }
            current = next;
        }
        return current;
    }

    public static String urlDecode(String text, boolean plusAsSpace) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        if (text.indexOf('%') < 0) {
            return plusAsSpace ? text.replace('+', ' ') : text;
        }
        // URLDecoder always maps '+' to space; re-encode it when '+' is literal
        String input = plusAsSpace ? text : text.replace("+", "%2B");
        try {
            return URLDecoder.decode(input, "UTF-8");
        } catch (UnsupportedEncodingException impossible) {
            throw new IllegalStateException("UTF-8 must be supported", impossible);
        } catch (IllegalArgumentException malformed) {
            return text;
        }
    }
}
