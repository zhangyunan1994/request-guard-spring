package io.github.zhangyunan1994.requestguard.boot;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class BoundedBodyRequestWrapperTest {

    @Test
    void downstreamSeesTheFullBodyWhenBufferLimitIsExceeded() throws IOException {
        byte[] content = new byte[9000];
        java.util.Arrays.fill(content, (byte) 'x');
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/echo") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        request.setContent(content);
        request.setContentType("application/json");

        BoundedBodyRequestWrapper wrapper = BoundedBodyRequestWrapper.wrap(request, 5000, ct -> true);

        assertNotNull(wrapper);
        assertArrayEquals(content, readAll(wrapper.getInputStream()));
    }

    @Test
    void returnsNullWhenThereIsNoBody() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/search");
        request.setContentType("application/json");

        assertNull(BoundedBodyRequestWrapper.wrap(request, 1024, ct -> true));
    }

    @Test
    void returnsNullForBinaryContentType() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/upload");
        request.setContent("maybe-attack-payload".getBytes(StandardCharsets.UTF_8));
        request.setContentType("image/png");

        assertNull(BoundedBodyRequestWrapper.wrap(request, 1024, RequestGuardFilter::isScannableContentType));
    }

    @Test
    void returnsNullWhenDeclaredSizeExceedsLimit() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/upload");
        byte[] content = new byte[2048];
        request.setContent(content);
        request.setContentType("application/json");

        assertNull(BoundedBodyRequestWrapper.wrap(request, 1024, ct -> true));
    }

    private static byte[] readAll(java.io.InputStream in) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }
}
