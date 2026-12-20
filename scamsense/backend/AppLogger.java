import java.time.Instant;

/**
 * Minimal structured logger that redacts secrets before writing to stdout/stderr.
 * Never logs raw user messages or API keys.
 */
public class AppLogger {
    private AppLogger() {
    }

    public static void info(String message) {
        System.out.println("[" + Instant.now() + "] [INFO] " + DataRedactor.redactSecrets(message));
    }

    public static void warn(String message) {
        System.err.println("[" + Instant.now() + "] [WARN] " + DataRedactor.redactSecrets(message));
    }

    public static void error(String message, Throwable error) {
        String detail = error == null ? "" : " (" + error.getClass().getSimpleName() + ")";
        System.err.println("[" + Instant.now() + "] [ERROR] " + DataRedactor.redactSecrets(message) + detail);
    }
}
