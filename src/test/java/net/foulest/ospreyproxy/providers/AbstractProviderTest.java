/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
package net.foulest.ospreyproxy.providers;

import com.github.benmanes.caffeine.cache.Cache;
import io.github.bucket4j.Bucket;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.result.LookupVerdict;
import org.assertj.core.api.Assertions;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.TimeUnit;

class AbstractProviderTest {

    private static class TestProvider extends AbstractProvider {

        TestProvider() {
        }

        TestProvider(Duration allowedCacheTTL, Duration blockedCacheTTL) {
            super(allowedCacheTTL, blockedCacheTTL);
        }

        @Override
        public @NonNull String getDisplayName() {
            return "Test";
        }

        @Override
        public @NonNull String getEndpointName() {
            return "test";
        }

        @Override
        public boolean isEnabled() {
            return true;
        }
    }

    private static class RateLimitDisabledProvider extends TestProvider {

        @Override
        public boolean isRateLimitingEnabled() {
            return false;
        }
    }

    private static class AbuseLimitDisabledProvider extends TestProvider {

        @Override
        public boolean isAbuseLimitingEnabled() {
            return false;
        }
    }

    // One provider's entries in a shared rate-limit cache, addressed by IP as the provider sees them
    private record ProviderView<V>(Cache<AbstractProvider.RateKey, V> cache, AbstractProvider provider) {

        void put(String ip, V value) {
            cache.put(new AbstractProvider.RateKey(provider, ip), value);
        }

        @Nullable V getIfPresent(String ip) {
            return cache.getIfPresent(new AbstractProvider.RateKey(provider, ip));
        }
    }

    private final TestProvider provider = new TestProvider();

    // --- Constructors ---

    @Test
    void defaultConstructorAllowsRoundTripCaching() {
        TestProvider defaultProvider = new TestProvider();
        defaultProvider.putCachedResult("example.com", LookupVerdict.ALLOWED);
        Assertions.assertThat(defaultProvider.getCachedResult("example.com")).isEqualTo(LookupVerdict.ALLOWED);
    }

    @Test
    void customConstructorAllowsRoundTripCaching() {
        TestProvider customProvider = new TestProvider(Duration.ofMinutes(30), Duration.ofMinutes(5));
        customProvider.putCachedResult("example.com", LookupVerdict.of(LookupResult.MALICIOUS));
        Assertions.assertThat(customProvider.getCachedResult("example.com"))
                .isEqualTo(LookupVerdict.of(LookupResult.MALICIOUS));
    }

    // --- getCachedResult / putCachedResult ---

    @Test
    void getCachedResultReturnsNullWhenNothingCached() {
        Assertions.assertThat(provider.getCachedResult("uncached.example.com")).isNull();
    }

    @Test
    void putCachedResultDoesNothingForFailedVerdict() {
        provider.putCachedResult("failed.example.com", LookupVerdict.FAILED);
        Assertions.assertThat(provider.getCachedResult("failed.example.com")).isNull();
    }

    @Test
    void putCachedResultDoesNothingForRateLimitedVerdict() {
        provider.putCachedResult("limited.example.com", LookupVerdict.RATE_LIMITED);
        Assertions.assertThat(provider.getCachedResult("limited.example.com")).isNull();
    }

    @Test
    void putCachedResultCachesAllowedOnlyVerdictInAllowedCache() {
        provider.putCachedResult("allowed.example.com", LookupVerdict.ALLOWED);
        Assertions.assertThat(provider.getCachedResult("allowed.example.com")).isEqualTo(LookupVerdict.ALLOWED);
    }

    @Test
    void putCachedResultCachesNonAllowedVerdictInBlockedCache() {
        provider.putCachedResult("malicious.example.com", LookupVerdict.of(LookupResult.MALICIOUS));
        Assertions.assertThat(provider.getCachedResult("malicious.example.com"))
                .isEqualTo(LookupVerdict.of(LookupResult.MALICIOUS));
    }

    @Test
    void theNewestCachedVerdictReplacesAnEarlierOneInTheOtherTier() {
        // Two racing lookups for one key can finish with different upstream answers; the later put wins
        provider.putCachedResult("racy.example.com", LookupVerdict.ALLOWED);
        provider.putCachedResult("racy.example.com", LookupVerdict.of(LookupResult.MALICIOUS));
        Assertions.assertThat(provider.getCachedResult("racy.example.com"))
                .isEqualTo(LookupVerdict.of(LookupResult.MALICIOUS));

        provider.putCachedResult("racy.example.com", LookupVerdict.ALLOWED);
        Assertions.assertThat(provider.getCachedResult("racy.example.com")).isEqualTo(LookupVerdict.ALLOWED);
    }

    // --- isRateLimitingEnabled ---

    @Test
    void isRateLimitingEnabledDefaultsToTrue() {
        Assertions.assertThat(provider.isRateLimitingEnabled()).isTrue();
    }

    // --- Buckets ---

    @Test
    void getBurstBucketReturnsSameInstanceForSameIp() {
        Bucket first = provider.getBurstBucket("1.2.3.4");
        Bucket second = provider.getBurstBucket("1.2.3.4");
        Assertions.assertThat(first).isNotNull().isSameAs(second);
    }

    @Test
    void getSustainedBucketReturnsSameInstanceForSameIp() {
        Bucket first = provider.getSustainedBucket("1.2.3.4");
        Bucket second = provider.getSustainedBucket("1.2.3.4");
        Assertions.assertThat(first).isNotNull().isSameAs(second);
    }

    @Test
    void getInvalidRequestBucketReturnsSameInstanceForSameIp() {
        Bucket first = provider.getInvalidRequestBucket("1.2.3.4");
        Bucket second = provider.getInvalidRequestBucket("1.2.3.4");
        Assertions.assertThat(first).isNotNull().isSameAs(second);
    }

    @Test
    void rateLimitBucketsShareOneCapAcrossProviders() {
        // Fifteen providers with 20,000 keys each: 300,000 buckets, three times the 100,000 shared cap
        int providers = 15;
        int keysPerProvider = 20_000;
        List<TestProvider> instances = new ArrayList<>();
        List<Bucket> originals = new ArrayList<>();

        for (int p = 0; p < providers; p++) {
            TestProvider instance = new TestProvider();
            instances.add(instance);

            for (int k = 0; k < keysPerProvider; k++) {
                originals.add(instance.getBurstBucket("shared-cap-" + k));
            }
        }

        // Caffeine evicts on its default executor, the common pool; wait for that maintenance to finish
        ForkJoinPool.commonPool().awaitQuiescence(30, TimeUnit.SECONDS);
        int retained = 0;

        for (int p = 0; p < providers; p++) {
            for (int k = 0; k < keysPerProvider; k++) {
                if (instances.get(p).getBurstBucket("shared-cap-" + k) == originals.get(p * keysPerProvider + k)) {
                    retained++;
                }
            }
        }

        Assertions.assertThat(retained).isLessThanOrEqualTo(100_000);
    }

    @Test
    void rateLimitStateIsKeptApartPerProvider() {
        TestProvider other = new TestProvider();
        provider.blockBurst("separate.example");

        Assertions.assertThat(provider.isBurstBlocked("separate.example")).isTrue();
        Assertions.assertThat(other.isBurstBlocked("separate.example")).isFalse();
        Assertions.assertThat(other.getBurstBucket("separate.example"))
                .isNotSameAs(provider.getBurstBucket("separate.example"));
    }

    // --- isBurstBlocked ---

    @Test
    void isBurstBlockedReturnsFalseWhenRateLimitingDisabled() {
        RateLimitDisabledProvider disabled = new RateLimitDisabledProvider();
        disabled.blockBurst("1.2.3.4");
        Assertions.assertThat(disabled.isBurstBlocked("1.2.3.4")).isFalse();
    }

    @Test
    void isBurstBlockedReturnsFalseWhenNoBlockRecorded() {
        Assertions.assertThat(provider.isBurstBlocked("no-block.example")).isFalse();
    }

    @Test
    void isBurstBlockedReturnsTrueWhenBlockedUntilFuture() {
        provider.blockBurst("blocked.example");
        Assertions.assertThat(provider.isBurstBlocked("blocked.example")).isTrue();
    }

    @Test
    void isBurstBlockedReturnsFalseWhenBlockHasExpired() throws ReflectiveOperationException {
        ProviderView<Instant> cache = new ProviderView<>(AbstractProvider.BURST_BLOCKED, provider);
        cache.put("expired.example", Instant.now().minusSeconds(10));
        Assertions.assertThat(provider.isBurstBlocked("expired.example")).isFalse();
    }

    // --- isSustainedBlocked ---

    @Test
    void isSustainedBlockedReturnsFalseWhenRateLimitingDisabled() {
        RateLimitDisabledProvider disabled = new RateLimitDisabledProvider();
        disabled.blockSustained("1.2.3.4");
        Assertions.assertThat(disabled.isSustainedBlocked("1.2.3.4")).isFalse();
    }

    @Test
    void isSustainedBlockedReturnsFalseWhenNoBlockRecorded() {
        Assertions.assertThat(provider.isSustainedBlocked("no-block.example")).isFalse();
    }

    @Test
    void isSustainedBlockedReturnsTrueWhenBlockedUntilFuture() {
        provider.blockSustained("blocked.example");
        Assertions.assertThat(provider.isSustainedBlocked("blocked.example")).isTrue();
    }

    @Test
    void isSustainedBlockedReturnsFalseWhenBlockHasExpired() throws ReflectiveOperationException {
        ProviderView<Instant> cache = new ProviderView<>(AbstractProvider.SUSTAINED_BLOCKED, provider);
        cache.put("expired.example", Instant.now().minusSeconds(10));
        Assertions.assertThat(provider.isSustainedBlocked("expired.example")).isFalse();
    }

    // --- isInvalidRequestBlocked ---

    @Test
    void isInvalidRequestBlockedReturnsFalseWhenAbuseLimitingDisabled() {
        AbuseLimitDisabledProvider disabled = new AbuseLimitDisabledProvider();
        disabled.blockInvalidRequest("1.2.3.4");
        Assertions.assertThat(disabled.isInvalidRequestBlocked("1.2.3.4")).isFalse();
    }

    @Test
    void isInvalidRequestBlockedReturnsFalseWhenNoBlockRecorded() {
        Assertions.assertThat(provider.isInvalidRequestBlocked("no-block.example")).isFalse();
    }

    @Test
    void isInvalidRequestBlockedReturnsTrueWhenBlockedUntilFuture() {
        provider.blockInvalidRequest("blocked.example");
        Assertions.assertThat(provider.isInvalidRequestBlocked("blocked.example")).isTrue();
    }

    @Test
    void isInvalidRequestBlockedReturnsFalseWhenBlockHasExpired() throws ReflectiveOperationException {
        ProviderView<Instant> cache = new ProviderView<>(AbstractProvider.INVALID_REQUEST_BLOCKED, provider);
        cache.put("expired.example", Instant.now().minusSeconds(10));
        Assertions.assertThat(provider.isInvalidRequestBlocked("expired.example")).isFalse();
    }

    // --- blockBurst ---

    @Test
    void blockBurstDoesNothingWhenRateLimitingDisabled() throws ReflectiveOperationException {
        RateLimitDisabledProvider disabled = new RateLimitDisabledProvider();
        disabled.blockBurst("1.2.3.4");
        ProviderView<Integer> violations = new ProviderView<>(AbstractProvider.BURST_VIOLATIONS, disabled);
        Assertions.assertThat(violations.getIfPresent("1.2.3.4")).isNull();
    }

    @Test
    void blockBurstIncrementsViolationCountAndInvalidatesBucket() throws ReflectiveOperationException {
        Bucket original = provider.getBurstBucket("violator.example");
        provider.blockBurst("violator.example");

        ProviderView<Integer> violations = new ProviderView<>(AbstractProvider.BURST_VIOLATIONS, provider);
        Assertions.assertThat(violations.getIfPresent("violator.example")).isEqualTo(1);
        Assertions.assertThat(provider.getBurstBucket("violator.example")).isNotSameAs(original);
    }

    @Test
    void blockBurstCapsBlockDurationAtOneHour() throws ReflectiveOperationException {
        for (int i = 0; i < 20; i++) {
            provider.blockBurst("repeat-violator.example");
        }

        ProviderView<Instant> blocked = new ProviderView<>(AbstractProvider.BURST_BLOCKED, provider);
        Instant unblockTime = blocked.getIfPresent("repeat-violator.example");
        Assertions.assertThat(unblockTime).isNotNull();

        long secondsUntilUnblock = Duration.between(Instant.now(), unblockTime).getSeconds();
        Assertions.assertThat(secondsUntilUnblock).isBetween(3590L, 3600L);
    }

    @Test
    void blockBurstStaysBlockedAfterManyRepeatViolations() throws ReflectiveOperationException {
        for (int i = 0; i < 200; i++) {
            provider.blockBurst("persistent-violator.example");
        }

        ProviderView<Instant> blocked = new ProviderView<>(AbstractProvider.BURST_BLOCKED, provider);
        Instant unblockTime = blocked.getIfPresent("persistent-violator.example");
        Assertions.assertThat(unblockTime).isNotNull();
        Assertions.assertThat(Duration.between(Instant.now(), unblockTime).getSeconds()).isBetween(3590L, 3600L);
    }

    // --- blockSustained ---

    @Test
    void blockSustainedDoesNothingWhenRateLimitingDisabled() throws ReflectiveOperationException {
        RateLimitDisabledProvider disabled = new RateLimitDisabledProvider();
        disabled.blockSustained("1.2.3.4");
        ProviderView<Integer> violations = new ProviderView<>(AbstractProvider.SUSTAINED_VIOLATIONS, disabled);
        Assertions.assertThat(violations.getIfPresent("1.2.3.4")).isNull();
    }

    @Test
    void blockSustainedIncrementsViolationCountAndInvalidatesBucket() throws ReflectiveOperationException {
        Bucket original = provider.getSustainedBucket("violator.example");
        provider.blockSustained("violator.example");

        ProviderView<Integer> violations = new ProviderView<>(AbstractProvider.SUSTAINED_VIOLATIONS, provider);
        Assertions.assertThat(violations.getIfPresent("violator.example")).isEqualTo(1);
        Assertions.assertThat(provider.getSustainedBucket("violator.example")).isNotSameAs(original);
    }

    @Test
    void blockSustainedStaysBlockedAfterManyRepeatViolations() throws ReflectiveOperationException {
        for (int i = 0; i < 200; i++) {
            provider.blockSustained("persistent-violator.example");
        }

        ProviderView<Instant> blocked = new ProviderView<>(AbstractProvider.SUSTAINED_BLOCKED, provider);
        Instant unblockTime = blocked.getIfPresent("persistent-violator.example");
        Assertions.assertThat(unblockTime).isNotNull();
        Assertions.assertThat(Duration.between(Instant.now(), unblockTime).getSeconds()).isBetween(3590L, 3600L);
    }

    @Test
    void blockSustainedCapsBlockDurationAtOneHour() throws ReflectiveOperationException {
        for (int i = 0; i < 20; i++) {
            provider.blockSustained("repeat-violator.example");
        }

        ProviderView<Instant> blocked = new ProviderView<>(AbstractProvider.SUSTAINED_BLOCKED, provider);
        Instant unblockTime = blocked.getIfPresent("repeat-violator.example");
        Assertions.assertThat(unblockTime).isNotNull();

        long secondsUntilUnblock = Duration.between(Instant.now(), unblockTime).getSeconds();
        Assertions.assertThat(secondsUntilUnblock).isBetween(3590L, 3600L);
    }

    // --- blockInvalidRequest ---

    @Test
    void blockInvalidRequestDoesNothingWhenAbuseLimitingDisabled() throws ReflectiveOperationException {
        AbuseLimitDisabledProvider disabled = new AbuseLimitDisabledProvider();
        disabled.blockInvalidRequest("1.2.3.4");
        ProviderView<Integer> violations = new ProviderView<>(AbstractProvider.INVALID_REQUEST_VIOLATIONS, disabled);
        Assertions.assertThat(violations.getIfPresent("1.2.3.4")).isNull();
    }

    @Test
    void blockInvalidRequestIncrementsViolationCountAndInvalidatesBucket() throws ReflectiveOperationException {
        Bucket original = provider.getInvalidRequestBucket("violator.example");
        provider.blockInvalidRequest("violator.example");

        ProviderView<Integer> violations = new ProviderView<>(AbstractProvider.INVALID_REQUEST_VIOLATIONS, provider);
        Assertions.assertThat(violations.getIfPresent("violator.example")).isEqualTo(1);
        Assertions.assertThat(provider.getInvalidRequestBucket("violator.example")).isNotSameAs(original);
    }

    @Test
    void blockInvalidRequestCapsBlockDurationAtOneHour() throws ReflectiveOperationException {
        for (int i = 0; i < 20; i++) {
            provider.blockInvalidRequest("repeat-violator.example");
        }

        ProviderView<Instant> blocked = new ProviderView<>(AbstractProvider.INVALID_REQUEST_BLOCKED, provider);
        Instant unblockTime = blocked.getIfPresent("repeat-violator.example");
        Assertions.assertThat(unblockTime).isNotNull();

        long secondsUntilUnblock = Duration.between(Instant.now(), unblockTime).getSeconds();
        Assertions.assertThat(secondsUntilUnblock).isBetween(3590L, 3600L);
    }

    // --- getViolatorId ---

    @Test
    void getViolatorIdReturnsSameIdForSameIp() {
        String first = provider.getViolatorId("1.2.3.4");
        String second = provider.getViolatorId("1.2.3.4");
        Assertions.assertThat(first).isEqualTo(second);
    }

    @Test
    void getViolatorIdReturnsDifferentIdsForDifferentIps() {
        String first = provider.getViolatorId("1.2.3.4");
        String second = provider.getViolatorId("5.6.7.8");
        Assertions.assertThat(first).isNotEqualTo(second);
        Assertions.assertThat(first).isEqualTo("#1");
        Assertions.assertThat(second).isEqualTo("#2");
    }

    @Test
    void escalatedBlockSecondsDoublesThenCapsAndNeverOverflows() {
        Duration base = Duration.ofSeconds(60);

        Assertions.assertThat(AbstractProvider.escalatedBlockSeconds(base, 1)).isEqualTo(60);
        Assertions.assertThat(AbstractProvider.escalatedBlockSeconds(base, 2)).isEqualTo(120);
        Assertions.assertThat(AbstractProvider.escalatedBlockSeconds(base, 7)).isEqualTo(3600);

        for (int violations : new int[]{56, 57, 63, 64, 1000, Integer.MAX_VALUE}) {
            Assertions.assertThat(AbstractProvider.escalatedBlockSeconds(base, violations)).isEqualTo(3600);
            Assertions.assertThat(AbstractProvider.escalatedBlockSeconds(Duration.ofSeconds(5), violations))
                    .isEqualTo(3600);
        }

        Assertions.assertThat(AbstractProvider.escalatedBlockSeconds(Duration.ofDays(1), 50)).isEqualTo(3600);
    }
}
