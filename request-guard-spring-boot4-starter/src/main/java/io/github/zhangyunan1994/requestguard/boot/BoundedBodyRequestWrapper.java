package io.github.zhangyunan1994.requestguard.boot;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.function.Predicate;

/**
 * Buffers at most {@code maxBytes} of the request body so the filter can inspect it
 * before the controller reads it. Downstream code always sees the full stream:
 * the buffered prefix first, then whatever is left of the original.
 */
final class BoundedBodyRequestWrapper extends HttpServletRequestWrapper {

    private final byte[] prefix;
    private final ServletInputStream remainder;
    private final Charset charset;

    private BoundedBodyRequestWrapper(HttpServletRequest request, byte[] prefix,
                                      ServletInputStream remainder, Charset charset) {
        super(request);
        this.prefix = prefix;
        this.remainder = remainder;
        this.charset = charset;
    }

    /**
     * Returns a wrapper, or null when the body must not / cannot be inspected
     * (missing body, non-text content type, declared size over the limit).
     */
    static BoundedBodyRequestWrapper wrap(HttpServletRequest request, long maxBytes,
                                          Predicate<String> contentTypeFilter) {
        String contentType = request.getContentType();
        if (contentType == null || !contentTypeFilter.test(contentType)) {
            return null;
        }
        long declared = request.getContentLengthLong();
        if (declared > maxBytes) {
            return null;
        }
        try {
            ServletInputStream in = request.getInputStream();
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            long total = 0;
            int read = -1;
            while (total <= maxBytes && (read = in.read(chunk)) != -1) {
                buffer.write(chunk, 0, read);
                total += read;
            }
            boolean complete = read == -1;
            byte[] prefix = buffer.toByteArray();
            if (complete && prefix.length == 0) {
                return null;
            }
            return new BoundedBodyRequestWrapper(request, prefix, in, resolveCharset(request));
        } catch (IOException ex) {
            // stream is already consumed; let downstream fail naturally on the broken stream
            return null;
        }
    }

    private static Charset resolveCharset(HttpServletRequest request) {
        String name = request.getCharacterEncoding();
        if (name != null) {
            try {
                return Charset.forName(name);
            } catch (IllegalArgumentException ignored) {
            }
        }
        return Charset.forName("UTF-8");
    }

    /** The buffered portion of the body as text (truncated when the body exceeds maxBytes). */
    String bodyText() {
        return new String(prefix, charset);
    }

    @Override
    public ServletInputStream getInputStream() {
        return new PrefixServletInputStream(prefix, remainder);
    }

    @Override
    public BufferedReader getReader() {
        return new BufferedReader(new InputStreamReader(getInputStream(), charset));
    }

    private static final class PrefixServletInputStream extends ServletInputStream {

        private final byte[] prefix;
        private int position;
        private final ServletInputStream remainder;
        private boolean finished;

        private PrefixServletInputStream(byte[] prefix, ServletInputStream remainder) {
            this.prefix = prefix;
            this.remainder = remainder;
        }

        @Override
        public boolean isFinished() {
            return position >= prefix.length && (finished || remainder.isFinished());
        }

        @Override
        public boolean isReady() {
            return position < prefix.length || remainder.isReady();
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            if (position < prefix.length) {
                throw new IllegalStateException("setReadListener only supported after the buffered prefix is consumed");
            }
            remainder.setReadListener(readListener);
        }

        @Override
        public int read() throws IOException {
            if (position < prefix.length) {
                return prefix[position++] & 0xff;
            }
            if (finished) {
                return -1;
            }
            int value = remainder.read();
            if (value == -1) {
                finished = true;
            }
            return value;
        }

        @Override
        public int read(byte[] target, int offset, int length) throws IOException {
            if (length == 0) {
                return 0;
            }
            if (position < prefix.length) {
                int copied = Math.min(length, prefix.length - position);
                System.arraycopy(prefix, position, target, offset, copied);
                position += copied;
                return copied;
            }
            if (finished) {
                return -1;
            }
            int value = remainder.read(target, offset, length);
            if (value == -1) {
                finished = true;
            }
            return value;
        }
    }
}
