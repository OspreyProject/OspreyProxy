/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.tenant;

import io.github.bucket4j.TimeMeter;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

class TenantTest {

    @Test
    void acceptsRequestsUntilEitherAggregateBudgetIsExhausted() {
        Tenant burstLimited = new Tenant("burst", new RateSettings(1, 60, 2, 60));
        Tenant sustainedLimited = new Tenant("sustained", new RateSettings(2, 60, 1, 60));

        Assertions.assertThat(burstLimited.id()).isEqualTo("burst");
        Assertions.assertThat(burstLimited.tryConsume()).isTrue();
        Assertions.assertThat(burstLimited.tryConsume()).isFalse();
        Assertions.assertThat(sustainedLimited.tryConsume()).isTrue();
        Assertions.assertThat(sustainedLimited.tryConsume()).isFalse();
    }

    @Test
    void refusedRequestsDoNotSpendTokensFromTheOtherLimit() {
        // Burst of 1 per second, sustained of 3 per hour: the sustained limit barely refills during the test
        AtomicLong nanos = new AtomicLong();
        Tenant tenant = new Tenant("flooded", new RateSettings(1, 1, 3, 3600), clock(nanos));

        Assertions.assertThat(tenant.tryConsume()).isTrue();

        // Refused by the burst limit, so none of these may spend the 2 sustained tokens left
        for (int i = 0; i < 100; i++) {
            Assertions.assertThat(tenant.tryConsume()).isFalse();
        }

        // Each second refills one burst token; the flooded tenant itself must still spend its 2 sustained tokens
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(1));
        Assertions.assertThat(tenant.tryConsume()).as("first sustained token after the flood").isTrue();
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(1));
        Assertions.assertThat(tenant.tryConsume()).as("second sustained token after the flood").isTrue();
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(1));
        Assertions.assertThat(tenant.tryConsume()).as("sustained budget exhausted").isFalse();
    }

    @Test
    void eachStretchOfRefusalsStartsOnceAndAnAdmittedRequestEndsIt() {
        AtomicLong nanos = new AtomicLong();
        Tenant tenant = new Tenant("flooded", new RateSettings(1, 1, 100, 3600), clock(nanos));

        Assertions.assertThat(tenant.tryConsume()).isTrue();
        Assertions.assertThat(tenant.tryConsume()).isFalse();
        Assertions.assertThat(tenant.startRefusing()).as("first refusal").isTrue();
        Assertions.assertThat(tenant.tryConsume()).isFalse();
        Assertions.assertThat(tenant.startRefusing()).as("still the same stretch").isFalse();

        // Once the budget refills and admits a request, the next refusal starts a new stretch
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(1));
        Assertions.assertThat(tenant.tryConsume()).isTrue();
        Assertions.assertThat(tenant.tryConsume()).isFalse();
        Assertions.assertThat(tenant.startRefusing()).as("new stretch after an admitted request").isTrue();
    }

    private static TimeMeter clock(AtomicLong nanos) {
        return new TimeMeter() {
            @Override
            public long currentTimeNanos() {
                return nanos.get();
            }

            @Override
            public boolean isWallClockBased() {
                return false;
            }
        };
    }
}
