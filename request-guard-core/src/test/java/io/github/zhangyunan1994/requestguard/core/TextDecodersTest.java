package io.github.zhangyunan1994.requestguard.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TextDecodersTest {

    @Test
    void decodesSimplePercentEncoding() {
        assertEquals("a'b", TextDecoders.urlDecode("a%27b", false));
    }

    @Test
    void decodesRecursivelyThroughMultipleLayers() {
        assertEquals("'", TextDecoders.urlDecodeRecursive("%2527", false));
        assertEquals("1' OR '1'='1", TextDecoders.urlDecodeRecursive("1%2527%2520OR%2520%25271%2527%253D%25271", true));
    }

    @Test
    void plusHandledPerContext() {
        assertEquals("a b", TextDecoders.urlDecode("a+b", true));
        assertEquals("a+b", TextDecoders.urlDecode("a+b", false));
        assertEquals("a+b c", TextDecoders.urlDecodeRecursive("a+b%20c", false));
    }

    @Test
    void malformedEncodingStopsDecoding() {
        assertEquals("100%zz", TextDecoders.urlDecode("100%zz", false));
        assertEquals("trailing%", TextDecoders.urlDecode("trailing%", false));
    }

    @Test
    void stripsNullBytes() {
        assertEquals("abc", TextDecoders.stripNulls("a\u0000bc"));
        assertEquals("abc", TextDecoders.stripNulls("abc"));
    }
}
