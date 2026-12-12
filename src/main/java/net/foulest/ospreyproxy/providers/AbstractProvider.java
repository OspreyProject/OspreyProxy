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
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import net.foulest.ospreyproxy.result.LookupVerdict;
import net.foulest.ospreyproxy.util.HashUtil;
import org.jetbrains.annotations.Contract;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Abstract base class for all Provider implementations, providing common caching and rate limiting logic.
 */
public abstract class AbstractProvider implements Provider {

    private static final long MAX_BLOCK_SECONDS = 3600L;
    private static final int MAX_BLOCK_DOUBLINGS = 12;
    private static final int RATE_LIMIT_CACHE_MAX_SIZE = 100_000;
    private static final int VIOLATOR_ID_CACHE_MAX_SIZE = 5_000;
    private static final int ALLOWED_RESULT_CACHE_MAX_SIZE = 25_000;
    private static final int BLOCKED_RESULT_CACHE_MAX_SIZE = 5_000;

    // Rate-limit state is shared by every provider and keyed by (provider, IP), so its total size is
    // capped once rather than once per provider bean, while each provider still sees only its own entries.

    // Caches for storing buckets per IP address
    static final Cache<RateKey, Bucket> BURST_BUCKETS = expireAfterAccess(Duration.ofHours(1));
    static final Cache<RateKey, Bucket> SUSTAINED_BUCKETS = expireAfterAccess(Duration.ofHours(1));
    static final Cache<RateKey, Bucket> INVALID_REQUEST_BUCKETS = expireAfterAccess(Duration.ofHours(1));

    // Caches for tracking temporarily blocked IPs
    static final Cache<RateKey, Instant> BURST_BLOCKED = expireAfterWrite(Duration.ofHours(1));
    static final Cache<RateKey, Instant> SUSTAINED_BLOCKED = expireAfterWrite(Duration.ofHours(2));
    static final Cache<RateKey, Instant> INVALID_REQUEST_BLOCKED = expireAfterWrite(Duration.ofHours(2));

    // Caches for counting violations to implement exponential backoff blocking
    static final Cache<RateKey, Integer> BURST_VIOLATIONS = expireAfterAccess(Duration.ofHours(24));
    static final Cache<RateKey, Integer> SUSTAINED_VIOLATIONS = expireAfterAccess(Duration.ofHours(24));
    static final Cache<RateKey, Integer> INVALID_REQUEST_VIOLATIONS = expireAfterAccess(Duration.ofHours(24));

    // Assigns a stable, session-scoped numeric ID to each violating IP for log correlation
    // without logging the hashed IP itself. Resets on restart.
    private final AtomicInteger violatorCounter = new AtomicInteger(0);
    private final Cache<String, String> violatorIdCache = Caffeine.newBuilder()
            .expireAfterAccess(Duration.ofHours(24))
            .maximumSize(VIOLATOR_ID_CACHE_MAX_SIZE)
            .build();

    // Separate caches per TTL tier; Caffeine does not support per-entry TTLs.
    private final Cache<String, LookupVerdict> allowedCache;
    private final Cache<String, LookupVerdict> blockedCache;

    // Per-instance Bandwidth definitions, built once from this provider's config methods
    private final Bandwidth burstBandwidth;
    private final Bandwidth sustainedBandwidth;
    private final Bandwidth invalidRequestBandwidth;

    // Per-instance block durations, captured from config methods at construction time
    private final Duration burstBlockDuration;
    private final Duration sustainedBlockDuration;
    private final Duration invalidRequestBlockDuration;

    /**
     * Key for the shared rate-limit caches: one provider's state for one (hashed) client IP.
     * Providers are compared by identity, since none overrides {@code equals}.
     *
     * @param provider The provider the state belongs to.
     * @param ip The hashed client IP.
     */
    record RateKey(@NonNull AbstractProvider provider, @NonNull String ip) {
    }

    protected AbstractProvider() {
        this(Duration.ofHours(1), Duration.ofMinutes(15));
    }

    private static <V> @NonNull Cache<RateKey, V> expireAfterAccess(@NonNull Duration ttl) {
        return Caffeine.newBuilder().expireAfterAccess(ttl).maximumSize(RATE_LIMIT_CACHE_MAX_SIZE).build();
    }

    private static <V> @NonNull Cache<RateKey, V> expireAfterWrite(@NonNull Duration ttl) {
        return Caffeine.newBuilder().expireAfterWrite(ttl).maximumSize(RATE_LIMIT_CACHE_MAX_SIZE).build();
    }

    private @NonNull RateKey key(@NonNull String ip) {
        return new RateKey(this, ip);
    }

    /**
     * @param allowedCacheTTL TTL for cached ALLOWED results.
     * @param blockedCacheTTL TTL for cached blocked results (MALICIOUS, PHISHING, etc.).
     *                        Shorter default since threat status can change quickly.
     */
    protected AbstractProvider(@NonNull Duration allowedCacheTTL, @NonNull Duration blockedCacheTTL) {
        allowedCache = Caffeine.newBuilder()
                .expireAfterWrite(allowedCacheTTL)
                .maximumSize(ALLOWED_RESULT_CACHE_MAX_SIZE)
                .build();

        blockedCache = Caffeine.newBuilder()
                .expireAfterWrite(blockedCacheTTL)
                .maximumSize(BLOCKED_RESULT_CACHE_MAX_SIZE)
                .build();

        int burstCapacity = rateLimitBurstCapacity();
        Duration burstWindow = rateLimitBurstWindow();

        burstBandwidth = Bandwidth.builder()
                .capacity(burstCapacity)
                .refillGreedy(burstCapacity, burstWindow)
                .build();

        int sustainedCapacity = rateLimitSustainedCapacity();
        Duration sustainedWindow = rateLimitSustainedWindow();

        sustainedBandwidth = Bandwidth.builder()
                .capacity(sustainedCapacity)
                .refillGreedy(sustainedCapacity, sustainedWindow)
                .build();

        int invalidRequestCapacity = rateLimitInvalidRequestCapacity();
        Duration invalidRequestWindow = rateLimitInvalidRequestWindow();

        invalidRequestBandwidth = Bandwidth.builder()
                .capacity(invalidRequestCapacity)
                .refillGreedy(invalidRequestCapacity, invalidRequestWindow)
                .build();

        burstBlockDuration = rateLimitBurstBlockDuration();
        sustainedBlockDuration = rateLimitSustainedBlockDuration();
        invalidRequestBlockDuration = rateLimitInvalidRequestBlockDuration();
    }

    /**
     * Gets a cached verdict for the given lookup string if one exists, or {@code null} if not.
     *
     * @param lookupStr The validated string to look up (host or URL).
     * @return The cached {@link LookupVerdict} for this string, or {@code null} if no cache entry exists.
     */
    public final @Nullable LookupVerdict getCachedResult(@NonNull String lookupStr) {
        String key = HashUtil.hashUrl(lookupStr);
        LookupVerdict blocked = blockedCache.getIfPresent(key);
        return blocked != null ? blocked : allowedCache.getIfPresent(key);
    }

    /**
     * Caches the given verdict for the given lookup string. Does nothing for control-state
     * verdicts ({@link LookupVerdict#FAILED}, {@link LookupVerdict#RATE_LIMITED}), which carry
     * no durable information about the host.
     *
     * @param lookupStr The validated string that was looked up (host or URL).
     * @param verdict The {@link LookupVerdict} to cache for this string.
     */
    public final void putCachedResult(@NonNull String lookupStr, @NonNull LookupVerdict verdict) {
        if (verdict.isFailed() || verdict.isRateLimited()) {
            return;
        }

        String key = HashUtil.hashUrl(lookupStr);

        // Each put then clears the key from the other tier, so the newest verdict wins. Clearing after the
        // put (not before) means two racing puts for one key can never leave an entry in both tiers.
        if (verdict.isAllowedOnly()) {
            allowedCache.put(key, verdict);
            blockedCache.invalidate(key);
        } else {
            blockedCache.put(key, verdict);
            allowedCache.invalidate(key);
        }
    }

    /**
     * Whether rate limiting is enabled for this provider.
     * Override to return {@code false} to disable all rate limiting.
     */
    @Override
    public boolean isRateLimitingEnabled() {
        return true;
    }

    /**
     * Maximum burst request capacity per IP within {@link #rateLimitBurstWindow()}.
     */
    @Contract(pure = true)
    private static int rateLimitBurstCapacity() {
        return 11;
    }

    /**
     * Maximum sustained request capacity per IP within {@link #rateLimitSustainedWindow()}.
     */
    @Contract(pure = true)
    private static int rateLimitSustainedCapacity() {
        return 400;
    }

    /**
     * Maximum invalid request capacity per IP within {@link #rateLimitInvalidRequestWindow()}.
     */
    @Contract(pure = true)
    private static int rateLimitInvalidRequestCapacity() {
        return 5;
    }

    /**
     * Rolling window for burst rate limiting.
     */
    @NonNull
    @Contract(pure = true)
    private static Duration rateLimitBurstWindow() {
        return Duration.ofSeconds(1);
    }

    /**
     * Rolling window for sustained rate limiting.
     */
    @NonNull
    @Contract(pure = true)
    private static Duration rateLimitSustainedWindow() {
        return Duration.ofMinutes(1);
    }

    /**
     * Rolling window for invalid request rate limiting.
     */
    @NonNull
    @Contract(pure = true)
    private static Duration rateLimitInvalidRequestWindow() {
        return Duration.ofMinutes(1);
    }

    /**
     * How long to block an IP on the first burst violation (doubles on each repeat).
     */
    @NonNull
    @Contract(pure = true)
    private static Duration rateLimitBurstBlockDuration() {
        return Duration.ofSeconds(5);
    }

    /**
     * How long to block an IP on the first sustained violation (doubles on each repeat).
     */
    @NonNull
    @Contract(pure = true)
    private static Duration rateLimitSustainedBlockDuration() {
        return Duration.ofMinutes(1);
    }

    /**
     * How long to block an IP on the first invalid-request violation (doubles on each repeat).
     */
    @NonNull
    @Contract(pure = true)
    private static Duration rateLimitInvalidRequestBlockDuration() {
        return Duration.ofSeconds(5);
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public @NonNull Bucket getBurstBucket(@NonNull String ip) {
        return BURST_BUCKETS.get(key(ip), s -> Bucket.builder().addLimit(burstBandwidth).build());
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public @NonNull Bucket getSustainedBucket(@NonNull String ip) {
        return SUSTAINED_BUCKETS.get(key(ip), s -> Bucket.builder().addLimit(sustainedBandwidth).build());
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public @NonNull Bucket getInvalidRequestBucket(@NonNull String ip) {
        return INVALID_REQUEST_BUCKETS.get(key(ip), s -> Bucket.builder().addLimit(invalidRequestBandwidth).build());
    }

    @Override
    public boolean isBurstBlocked(@NonNull String ip) {
        if (!isRateLimitingEnabled()) {
            return false;
        }

        Instant unblockTime = BURST_BLOCKED.getIfPresent(key(ip));
        return unblockTime != null && Instant.now().isBefore(unblockTime);
    }

    @Override
    public boolean isSustainedBlocked(@NonNull String ip) {
        if (!isRateLimitingEnabled()) {
            return false;
        }

        Instant unblockTime = SUSTAINED_BLOCKED.getIfPresent(key(ip));
        return unblockTime != null && Instant.now().isBefore(unblockTime);
    }

    @Override
    public boolean isInvalidRequestBlocked(@NonNull String ip) {
        if (!isAbuseLimitingEnabled()) {
            return false;
        }

        Instant unblockTime = INVALID_REQUEST_BLOCKED.getIfPresent(key(ip));
        return unblockTime != null && Instant.now().isBefore(unblockTime);
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public void blockBurst(@NonNull String ip) {
        if (!isRateLimitingEnabled()) {
            return;
        }

        int violations = BURST_VIOLATIONS.asMap().merge(key(ip), 1, Integer::sum);
        long blockSeconds = escalatedBlockSeconds(burstBlockDuration, violations);

        BURST_BLOCKED.put(key(ip), Instant.now().plusSeconds(blockSeconds));
        BURST_BUCKETS.invalidate(key(ip));
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public void blockSustained(@NonNull String ip) {
        if (!isRateLimitingEnabled()) {
            return;
        }

        int violations = SUSTAINED_VIOLATIONS.asMap().merge(key(ip), 1, Integer::sum);
        long blockSeconds = escalatedBlockSeconds(sustainedBlockDuration, violations);

        SUSTAINED_BLOCKED.put(key(ip), Instant.now().plusSeconds(blockSeconds));
        SUSTAINED_BUCKETS.invalidate(key(ip));
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public void blockInvalidRequest(@NonNull String ip) {
        if (!isAbuseLimitingEnabled()) {
            return;
        }

        int violations = INVALID_REQUEST_VIOLATIONS.asMap().merge(key(ip), 1, Integer::sum);
        long blockSeconds = escalatedBlockSeconds(invalidRequestBlockDuration, violations);

        INVALID_REQUEST_BLOCKED.put(key(ip), Instant.now().plusSeconds(blockSeconds));
        INVALID_REQUEST_BUCKETS.invalidate(key(ip));
    }

    /**
     * Computes a block length that doubles with each repeat violation, capped at one hour. The doubling
     * is limited before it is applied so a persistent offender cannot overflow the multiplication into
     * a zero or negative (already expired) block.
     *
     * @param baseDuration The block length for a first violation.
     * @param violations The offender's violation count, including the current one.
     * @return The block length in seconds, between zero and 3600.
     */
    static long escalatedBlockSeconds(@NonNull Duration baseDuration, int violations) {
        int shift = Math.max(0, Math.min(violations - 1, MAX_BLOCK_DOUBLINGS));
        long base = Math.min(baseDuration.toSeconds(), MAX_BLOCK_SECONDS);
        return Math.min(base << shift, MAX_BLOCK_SECONDS);
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public @NonNull String getViolatorId(@NonNull String ip) {
        return violatorIdCache.get(ip, s -> "#" + violatorCounter.incrementAndGet());
    }
}
