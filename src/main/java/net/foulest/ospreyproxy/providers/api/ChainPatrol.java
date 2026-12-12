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
package net.foulest.ospreyproxy.providers.api;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import net.foulest.ospreyproxy.providers.AbstractProvider;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.util.APIKeyUtil;
import net.foulest.ospreyproxy.util.JacksonUtil;
import org.apache.hc.core5.http.Method;
import org.jspecify.annotations.NonNull;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Provider implementation for ChainPatrol.
 */
@Slf4j
@Component
public class ChainPatrol extends AbstractProvider {

    private static final String API_KEY = System.getenv("CHAINPATROL_API_KEY");
    private static final String API_URL = "https://app.chainpatrol.io/api/v2/asset/check";

    /**
     * Validates the provider configuration after construction.
     * Ensures that if the provider is enabled, the API key is set and not blank.
     */
    @PostConstruct
    public void validateConfig() {
        APIKeyUtil.requireNonBlank(API_KEY, "CHAINPATROL_API_KEY environment variable is invalid or not set");
    }

    @Override
    public @NonNull String getDisplayName() {
        return "ChainPatrol";
    }

    @Override
    public @NonNull String getEndpointName() {
        return "chainpatrol";
    }

    @Override
    public boolean isEnabled() {
        return true;
    }

    @Override
    public @NonNull String getApiUrl() {
        return API_URL;
    }

    @Override
    public @NonNull String getApiKey() {
        return APIKeyUtil.orEmpty(API_KEY);
    }

    @Override
    public @NonNull Method getMethod() {
        return Method.POST;
    }

    @SuppressWarnings("NestedMethodCall")
    @Override
    public @NonNull Map<String, String> getHeaders() {
        return Map.of(
                "X-API-KEY", getApiKey()
        );
    }

    @Override
    public @NonNull Map<String, Object> buildBody(@NonNull String url) {
        return Map.of(
                "content", url
        );
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public @NonNull LookupResult interpret(byte @NonNull [] responseBytes, @NonNull String url) {
        String displayName = getDisplayName();

        try {
            Map<String, Object> data = JacksonUtil.MAPPER.readValue(responseBytes, JacksonUtil.MAP_TYPE_OBJECT);
            Object status = data.get("status");

            // Only recognized answers become a verdict; anything else (an error body served with
            // HTTP 200, a renamed field, a new status) is FAILED, which is never cached as clean
            if (!(status instanceof String statusStr)) {
                log.warn("[{}] Response missing or invalid 'status' field", displayName);
                return LookupResult.FAILED;
            }

            return switch (statusStr) {
                case "BLOCKED" -> LookupResult.PHISHING;
                case "UNKNOWN", "ALLOWED" -> LookupResult.ALLOWED;
                default -> {
                    log.warn("[{}] Unexpected 'status' value: {}", displayName, statusStr);
                    yield LookupResult.FAILED;
                }
            };
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("[{}] Failed to interpret response: {} ({})",
                    displayName, e.getMessage(), e.getClass().getName());
            return LookupResult.FAILED;
        }
    }
}
