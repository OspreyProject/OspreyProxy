package net.foulest.ospreyproxy.tenant;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.TimeMeter;
import org.jspecify.annotations.NonNull;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A single tenant: its opaque id and its own aggregate rate budget. The id is what tags logs and
 * metrics; it is an operator-chosen string, never end-user input, so it is safe as a metric label.
 */
public final class Tenant {

    private final String id;
    public final RateSettings rate;
    private final Bucket bucket;

    // Whether the budget has refused a request since the last one it admitted
    private final AtomicBoolean refusing = new AtomicBoolean();

    /**
     * Constructs a new Tenant with the given id and rate settings.
     *
     * @param id   The opaque tenant id used to tag logs, metrics, and rate-limit keys.
     * @param rate The rate settings for this tenant, including burst and sustained capacities and windows.
     */
    public Tenant(@NonNull String id, @NonNull RateSettings rate) {
        this(id, rate, TimeMeter.SYSTEM_MILLISECONDS);
    }

    /**
     * Constructs a new Tenant whose budget refills against the given clock, so tests can advance time.
     *
     * @param id        The opaque tenant id used to tag logs, metrics, and rate-limit keys.
     * @param rate      The rate settings for this tenant, including burst and sustained capacities and windows.
     * @param timeMeter The clock the budget refills against; production uses Bucket4j's default millisecond clock.
     */
    Tenant(@NonNull String id, @NonNull RateSettings rate, @NonNull TimeMeter timeMeter) {
        this.id = id;
        this.rate = rate;

        Bandwidth burst = Bandwidth.builder()
                .capacity(rate.burstCapacity())
                .refillGreedy(rate.burstCapacity(), Duration.ofSeconds(rate.burstWindowSeconds()))
                .build();

        Bandwidth sustained = Bandwidth.builder()
                .capacity(rate.sustainedCapacity())
                .refillGreedy(rate.sustainedCapacity(), Duration.ofSeconds(rate.sustainedWindowSeconds()))
                .build();

        // One bucket holding both limits, so a request is admitted or refused atomically: a request
        // refused by one limit never spends a token from the other
        bucket = Bucket.builder().withCustomTimePrecision(timeMeter).addLimit(burst).addLimit(sustained).build();
    }

    /**
     * Returns this tenant's opaque identifier.
     *
     * @return The opaque tenant id used to tag logs, metrics, and rate-limit keys.
     */
    public @NonNull String id() {
        return id;
    }

    /**
     * Consumes one token from this tenant's aggregate budget.
     *
     * @return {@code true} if the request is within budget, {@code false} if the tenant is over
     *         either its burst or sustained allowance.
     */
    public boolean tryConsume() {
        boolean admitted = bucket.tryConsume(1);

        // Read before writing so the common admitted request never writes the shared flag
        if (admitted && refusing.get()) {
            refusing.set(false);
        }
        return admitted;
    }

    /**
     * Records that this tenant's budget refused a request, reporting whether this starts a new stretch of
     * refusals, so the caller can log running out of budget once rather than on every refused request.
     *
     * @return {@code true} for the first refusal since the last admitted request, {@code false} otherwise.
     */
    public boolean startRefusing() {
        return refusing.compareAndSet(false, true);
    }
}
