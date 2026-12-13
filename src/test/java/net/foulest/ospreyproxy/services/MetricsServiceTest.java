package net.foulest.ospreyproxy.services;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tags;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

class MetricsServiceTest {

    @Test
    void recordsAllMetricsWithExpectedTags() {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        MetricsService metrics = new MetricsService(registry);

        metrics.recordRequest("provider");
        metrics.recordRequest("provider", "tenant");
        metrics.recordCacheHit();
        metrics.recordCacheMiss();
        metrics.recordBlocked("provider", 429);
        metrics.recordBlocked("provider", 503, "tenant");
        metrics.recordUpdateServed("beta", "1.2.3");

        assertThat(registry.get("osprey.requests.total").tag("provider", "provider").tag("tenant", "anonymous")
                .counter().count()).isEqualTo(1);
        assertThat(registry.get("osprey.requests.total").tag("tenant", "tenant").counter().count()).isEqualTo(1);
        assertThat(registry.get("osprey.cache.hits").counter().count()).isEqualTo(1);
        assertThat(registry.get("osprey.cache.misses").counter().count()).isEqualTo(1);
        assertThat(registry.get("osprey.requests.blocked").tag("status", "429").tag("tenant", "anonymous")
                .counter().count()).isEqualTo(1);
        assertThat(registry.get("osprey.requests.blocked").tag("status", "503").tag("tenant", "tenant")
                .counter().count()).isEqualTo(1);
        assertThat(registry.get("osprey.updates.served").tag("channel", "beta").tag("version", "1.2.3")
                .counter().count()).isEqualTo(1);
    }

    @Test
    void repeatedRecordsReuseTheRegisteredCountersInsteadOfLookingThemUpAgain() {
        MeterRegistry registry = spy(new SimpleMeterRegistry());
        MetricsService metrics = new MetricsService(registry);

        for (int i = 0; i < 3; i++) {
            metrics.recordRequest("provider", "tenant");
            metrics.recordBlocked("provider", 429, "tenant");
            metrics.recordCacheHit();
            metrics.recordCacheMiss();
        }

        verify(registry, times(1)).counter(eq("osprey.requests.total"), any(Tags.class));
        verify(registry, times(1)).counter(eq("osprey.requests.blocked"), any(Tags.class));
        verify(registry, times(1)).counter("osprey.cache.hits");
        verify(registry, times(1)).counter("osprey.cache.misses");
        assertThat(registry.get("osprey.requests.total").tag("tenant", "tenant").counter().count()).isEqualTo(3);
        assertThat(registry.get("osprey.requests.blocked").tag("status", "429").counter().count()).isEqualTo(3);
        assertThat(registry.get("osprey.cache.hits").counter().count()).isEqualTo(3);
        assertThat(registry.get("osprey.cache.misses").counter().count()).isEqualTo(3);

        // A different tag combination is still its own counter
        metrics.recordRequest("provider", "other");
        metrics.recordBlocked("provider", 503, "tenant");
        assertThat(registry.get("osprey.requests.total").tag("tenant", "other").counter().count()).isEqualTo(1);
        assertThat(registry.get("osprey.requests.blocked").tag("status", "503").counter().count()).isEqualTo(1);
    }
}
