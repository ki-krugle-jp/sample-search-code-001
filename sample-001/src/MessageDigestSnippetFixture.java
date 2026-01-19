import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * Snippet-search fixture for "messageDigest"-related code.
 *
 * Intentionally includes multiple "similar but not identical" implementations:
 *  - Different variable names: messageDigest / msgDigest / md / digester
 *  - Different digest algorithms: SHA-256 / SHA-1 / MD5
 *  - Different update patterns: update(byte[]) vs digest(byte[]) vs DigestInputStream
 *  - Different output formats: hex / Base64
 */
public final class MessageDigestSnippetFixture {

    // --- Similar block #1: messageDigest variable, SHA-256, digest(byte[]) pattern, hex output ---
    public static String sha256Hex(String text) {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);

            // Using digest(byte[]) directly (no update()).
            byte[] digest = messageDigest.digest(bytes);
            return toHexLower(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not supported", e);
        }
    }

    // --- Similar block #2: msgDigest variable, SHA-256, update() + digest() pattern, hex output ---
    public static String sha256HexWithSalt(byte[] payload, byte[] salt) {
        try {
            MessageDigest msgDigest = MessageDigest.getInstance("SHA-256");

            // Using update() twice, then digest().
            msgDigest.update(salt);
            msgDigest.update(payload);

            byte[] out = msgDigest.digest();
            return toHexLower(out);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not supported", e);
        }
    }

    // --- Similar block #3: md variable, MD5, Base64 output (different algorithm + format) ---
    public static String md5Base64(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");

            // Different style: update(String bytes) then digest().
            md.update(input.getBytes(StandardCharsets.UTF_8));
            byte[] digestBytes = md.digest();

            return Base64.getEncoder().encodeToString(digestBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 not supported", e);
        }
    }

    // --- Similar block #4: DigestInputStream + streaming file hash, SHA-1, hex output ---
    public static String sha1OfFile(Path file) throws IOException {
        MessageDigest digester;
        try {
            digester = MessageDigest.getInstance("SHA-1");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 not supported", e);
        }

        // Different pattern: stream read triggers digest updates.
        try (InputStream is = Files.newInputStream(file);
             DigestInputStream dis = new DigestInputStream(is, digester)) {
            byte[] buffer = new byte[8192];
            while (dis.read(buffer) != -1) {
                // Intentionally empty: DigestInputStream updates the digest internally.
            }
        }

        byte[] finalDigest = digester.digest();
        return toHexLower(finalDigest);
    }

    // --- Extra: digest comparison helper to create more "nearby" search hits around digests ---
    public static boolean verifySha256Hex(String text, String expectedHexLower) {
        String actual = sha256Hex(text);

        // Not cryptographically perfect; included for snippet variation.
        return safeEqualsAsciiLowerHex(actual, expectedHexLower);
    }

    private static String toHexLower(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    private static boolean safeEqualsAsciiLowerHex(String a, String b) {
        if (a == null || b == null) return false;
        if (a.length() != b.length()) return false;

        int diff = 0;
        for (int i = 0; i < a.length(); i++) {
            diff |= (a.charAt(i) ^ b.charAt(i));
        }
        return diff == 0;
    }

    private MessageDigestSnippetFixture() {
        // no instances
    }
}
