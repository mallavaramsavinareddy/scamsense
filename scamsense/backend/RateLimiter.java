import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe sliding-window per-client rate limiter with bounded memory cleanup.
 */
public class RateLimiter {
    private static final int MAX_TRACKED_KEYS = 4096;
    private static final long CLEANUP_INTERVAL_OPS = 200;

    private final int maxRequests;
    private final long windowMillis;
    private final Map<String, Deque<Long>> buckets = new ConcurrentHashMap<>();
    private final AtomicLong ops = new AtomicLong(0);

    public RateLimiter(int maxRequests, long windowMillis) {
        this.maxRequests = Math.max(1, maxRequests);
        this.windowMillis = Math.max(1000L, windowMillis);
    }

    public static final class Decision {
        public final boolean allowed;
        public final int remaining;
        public final long retryAfterSeconds;

        public Decision(boolean allowed, int remaining, long retryAfterSeconds) {
            this.allowed = allowed;
            this.remaining = remaining;
            this.retryAfterSeconds = retryAfterSeconds;
        }
    }

    public Decision tryAcquire(String clientKey) {
        String key = (clientKey == null || clientKey.isEmpty()) ? "unknown" : clientKey;
        long now = System.currentTimeMillis();
        long cutoff = now - windowMillis;

        if (ops.incrementAndGet() % CLEANUP_INTERVAL_OPS == 0 || buckets.size() > MAX_TRACKED_KEYS) {
            evictStale(cutoff);
        }

        Deque<Long> timestamps = buckets.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst() <= cutoff) {
                timestamps.pollFirst();
            }
            if (timestamps.size() >= maxRequests) {
                Long oldest = timestamps.peekFirst();
                long waitMs = oldest == null ? windowMillis : Math.max(1000L, (oldest + windowMillis) - now);
                long retrySeconds = (long) Math.ceil(waitMs / 1000.0);
                return new Decision(false, 0, retrySeconds);
            }
            timestamps.addLast(now);
            int remaining = Math.max(0, maxRequests - timestamps.size());
            return new Decision(true, remaining, 0);
        }
    }

    private void evictStale(long cutoff) {
        Iterator<Map.Entry<String, Deque<Long>>> it = buckets.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Deque<Long>> entry = it.next();
            Deque<Long> q = entry.getValue();
            synchronized (q) {
                while (!q.isEmpty() && q.peekFirst() <= cutoff) {
                    q.pollFirst();
                }
                if (q.isEmpty()) {
                    it.remove();
                }
            }
        }
    }

    public int getMaxRequests() {
        return maxRequests;
    }
}
