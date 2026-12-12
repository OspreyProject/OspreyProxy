/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.services;

import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;

class CircuitBreakerServiceTest {

    @Test
    void recordsSuccessAndRegistersEachProviderOnlyOnce() {
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(CircuitBreakerConfig.ofDefaults());
        CircuitBreakerService service = new CircuitBreakerService(registry);

        Assertions.assertThat(service.isOpen("provider")).isFalse();
        service.recordSuccess("provider", 12);
        service.recordSuccess("provider", 13);

        Assertions.assertThat(registry.circuitBreaker("provider").getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(2);
    }

    @Test
    void opensCircuitAfterConfiguredFailureAndReportsOpenState() {
        CircuitBreakerConfig config = CircuitBreakerConfig.custom()
                .slidingWindowSize(1)
                .minimumNumberOfCalls(1)
                .failureRateThreshold(1)
                .waitDurationInOpenState(Duration.ofMillis(1))
                .build();
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(config);
        CircuitBreakerService service = new CircuitBreakerService(registry);

        service.recordFailure("downstream", 9, new IllegalStateException("down"));

        Assertions.assertThat(service.isOpen("downstream")).isTrue();

        // An I/O failure is recorded as it is, not wrapped
        IOException reset = new IOException("connection reset");
        service.recordFailure("io", 9, reset);
        Assertions.assertThat(service.isOpen("io")).isTrue();
        Assertions.assertThat(registry.circuitBreaker("io").getMetrics().getNumberOfFailedCalls()).isEqualTo(1);
    }

    @Test
    void halfOpenAdmitsOnlyPermittedCallsAndReleasedPermissionsCanBeReused() {
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(CircuitBreakerConfig.custom()
                .permittedNumberOfCallsInHalfOpenState(2)
                .waitDurationInOpenState(Duration.ofMinutes(5))
                .build());
        CircuitBreakerService service = new CircuitBreakerService(registry);

        Assertions.assertThat(service.isCallRejected("trial")).isFalse();
        registry.circuitBreaker("trial").transitionToOpenState();
        Assertions.assertThat(service.isCallRejected("trial")).isTrue();
        registry.circuitBreaker("trial").transitionToHalfOpenState();

        Assertions.assertThat(service.isCallRejected("trial")).isFalse();
        Assertions.assertThat(service.isCallRejected("trial")).isFalse();
        Assertions.assertThat(service.isCallRejected("trial")).isTrue();

        service.releasePermission("trial");
        Assertions.assertThat(service.isCallRejected("trial")).isFalse();
    }

    @Test
    void countsNonIoFailuresSuchAsHttpStatusMarkersTowardOpeningTheCircuit() {
        CircuitBreakerConfig config = CircuitBreakerConfig.custom()
                .slidingWindowSize(1)
                .minimumNumberOfCalls(1)
                .failureRateThreshold(1)
                .recordExceptions(IOException.class)
                .waitDurationInOpenState(Duration.ofMinutes(1))
                .build();
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(config);
        CircuitBreakerService service = new CircuitBreakerService(registry);

        service.recordFailure("limited", 9, new RuntimeException("HTTP 429"));

        Assertions.assertThat(service.isOpen("limited")).isTrue();
    }
}
