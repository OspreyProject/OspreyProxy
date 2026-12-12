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
import org.jspecify.annotations.NonNull;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Provider implementation for PrecisionSec.
 */
@Slf4j
@Component
public class PrecisionSec extends AbstractProvider {

    private static final String API_KEY = System.getenv("PRECISIONSEC_API_KEY");
    private static final String API_URL = "https://api.precisionsec.com/check_domain/";

    /**
     * Validates the provider configuration after construction.
     * Ensures that if the provider is enabled, the API key is set and not blank.
     */
    @PostConstruct
    public void validateConfig() {
        APIKeyUtil.requireNonBlank(API_KEY, "PRECISIONSEC_API_KEY environment variable is not set");
    }

    @Override
    public @NonNull String getDisplayName() {
        return "PrecisionSec";
    }

    @Override
    public @NonNull String getEndpointName() {
        return "precisionsec";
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

    @SuppressWarnings("NestedMethodCall")
    @Override
    public @NonNull Map<String, String> getHeaders() {
        return Map.of("API-Key", getApiKey());
    }

    @Override
    public boolean isStripToHost() {
        return true;
    }

    @Override
    public @NonNull String buildRequestUrl(@NonNull String url) {
        return API_URL + url;
    }

    @Override
    @SuppressWarnings("NestedMethodCall")
    public @NonNull LookupResult interpret(byte @NonNull [] responseBytes, @NonNull String url) {
        String displayName = getDisplayName();

        try {
            Map<String, Object> data = JacksonUtil.MAPPER.readValue(responseBytes, JacksonUtil.MAP_TYPE_OBJECT);
            Object result = data.get("result");

            if ("Malicious".equals(result)) {
                return LookupResult.MALICIOUS;
            }

            // Only the recognized clean answer is ALLOWED; a missing or new value is FAILED
            if ("No result".equals(result)) {
                return LookupResult.ALLOWED;
            }

            log.warn("[{}] Unexpected result value: {}", displayName, result);
            return LookupResult.FAILED;
        } catch (@SuppressWarnings("OverlyBroadCatchBlock") Exception e) {
            log.warn("[{}] Failed to interpret response: {} ({})",
                    displayName, e.getMessage(), e.getClass().getName());
            return LookupResult.FAILED;
        }
    }
}
