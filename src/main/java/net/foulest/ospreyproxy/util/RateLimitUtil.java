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
package net.foulest.ospreyproxy.util;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.foulest.ospreyproxy.exceptions.StatusCodeException;
import net.foulest.ospreyproxy.providers.Provider;
import org.jspecify.annotations.NonNull;

/**
 * Utility class for rate limit checks and invalid request handling.
 */
@Slf4j
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class RateLimitUtil {

    /**
     * Longest rejection message written to the log; longer ones are truncated.
     */
    private static final int MAX_LOG_MESSAGE_LENGTH = 1024;

    /**
     * Checks if the given {@code hashedIp} is burst-blocked or has exceeded the burst rate limit.
     * Consumes one token from the burst bucket if not already blocked.
     *
     * @param provider The provider to look up the burst bucket from.
     * @param hashedIp The hashed IP address to lookup and consume from.
     * @param providerName The provider name for logging purposes.
     * @return {@code true} if the IP is blocked or has exceeded the rate limit, {@code false} otherwise.
     */
    static boolean isBurstBlocked(@NonNull Provider provider,
                                  @NonNull String hashedIp,
                                  @NonNull String providerName) {
        // Checks if rate limiting is enabled for the provider
        if (!provider.isRateLimitingEnabled()) {
            return false;
        }

        // Checks if the IP is already blocked
        if (provider.isBurstBlocked(hashedIp)) {
            return true;
        }

        // Consumes a token to lookup if the IP has hit the rate limit
        if (!provider.getBurstBucket(hashedIp).tryConsume(1)) {
            String violatorId = provider.getViolatorId(hashedIp);
            log.warn("[{}] 'Burst' rate limit hit for {}", providerName, violatorId);
            provider.blockBurst(hashedIp);
            return true;
        }
        return false;
    }

    /**
     * Checks if the given {@code hashedIp} is sustained-blocked or has exceeded the sustained rate limit.
     * Consumes one token from the sustained bucket if not already blocked.
     *
     * @param provider The provider to look up the sustained bucket from.
     * @param hashedIp The hashed IP address to lookup and consume from.
     * @param providerName The provider name for logging purposes.
     * @return {@code true} if the IP is blocked or has exceeded the rate limit, {@code false} otherwise.
     */
    static boolean isSustainedBlocked(@NonNull Provider provider,
                                      @NonNull String hashedIp,
                                      @NonNull String providerName) {
        // Checks if rate limiting is enabled for the provider
        if (!provider.isRateLimitingEnabled()) {
            return false;
        }

        // Checks if the IP is already blocked. Not logged: the block was logged when it started, and a
        // client hammering through a block of up to an hour would otherwise log every request
        if (provider.isSustainedBlocked(hashedIp)) {
            return true;
        }

        // Consumes a token to lookup if the IP has hit the rate limit
        if (!provider.getSustainedBucket(hashedIp).tryConsume(1)) {
            String violatorId = provider.getViolatorId(hashedIp);
            log.warn("[{}] 'Sustained' rate limit hit for {}", providerName, violatorId);
            provider.blockSustained(hashedIp);
            return true;
        }
        return false;
    }

    /**
     * Consumes one token from the invalid-request bucket for the given {@code hashedIp}.
     * Blocks the {@code hashedIp} if the bucket is exhausted. Logs the rejection reason.
     *
     * @param provider The provider to consume the invalid request token from.
     * @param hashedIp The hashed IP address to lookup and consume from.
     * @param providerName The provider name for logging purposes.
     * @param rawLogMessage The warning message to log when the request is rejected. It may embed
     *                      client-supplied text, so control characters are escaped and the length capped.
     */
    public static void rejectInvalidRequest(@NonNull Provider provider,
                                            @NonNull String hashedIp,
                                            @NonNull String providerName,
                                            @NonNull String rawLogMessage) {
        String logMessage = sanitizeForLog(rawLogMessage);

        // Checks if abuse limiting is enabled for the provider
        if (!provider.isAbuseLimitingEnabled()) {
            if (!logMessage.isEmpty()) {
                log.warn("[{}] {}", providerName, logMessage);
            }
            return;
        }

        // Checks if the IP is already blocked for invalid requests
        if (provider.isInvalidRequestBlocked(hashedIp)) {
            log.warn("[{}] 'Invalid request' block active for {}", providerName, provider.getViolatorId(hashedIp));
            throw new StatusCodeException(ErrorUtil.RESP_429);
        }

        // Consumes a token to lookup if the IP has hit the invalid request limit
        if (!provider.getInvalidRequestBucket(hashedIp).tryConsume(1)) {
            String violatorId = provider.getViolatorId(hashedIp);
            log.warn("[{}] 'Invalid request' rate limit hit for {}", providerName, violatorId);
            provider.blockInvalidRequest(hashedIp);
            throw new StatusCodeException(ErrorUtil.RESP_429);
        }

        // If the IP is not yet blocked, log the reason
        if (!logMessage.isEmpty()) {
            log.warn("[{}] {}", providerName, logMessage);
        }
    }

    /**
     * Makes a message that may embed client-supplied text safe to write to a log line: every control
     * character (including CR and LF, which could forge extra log lines) becomes an underscore, and
     * the message is capped so an 8 KB URL cannot bloat the log.
     *
     * @param message The message to sanitize.
     * @return The sanitized message.
     */
    static @NonNull String sanitizeForLog(@NonNull String message) {
        int length = Math.min(message.length(), MAX_LOG_MESSAGE_LENGTH);
        StringBuilder out = new StringBuilder(length + 3);

        for (int i = 0; i < length; i++) {
            char c = message.charAt(i);
            out.append(Character.isISOControl(c) ? '_' : c);
        }

        if (message.length() > length) {
            out.append("...");
        }
        return out.toString();
    }
}
