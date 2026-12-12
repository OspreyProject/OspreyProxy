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
package net.foulest.ospreyproxy.providers.dns;

import net.foulest.ospreyproxy.providers.AbstractDNSProvider;
import net.foulest.ospreyproxy.result.LookupResult;
import net.foulest.ospreyproxy.services.CircuitBreakerService;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Provider implementation for Quad9.
 */
@Component
public class Quad9 extends AbstractDNSProvider {

    private static final String API_URL = "https://dns.quad9.net/dns-query?dns=";

    /**
     * Constructor for the provider.
     *
     * @param circuitBreakerService The circuit breaker service to use for handling failures.
     */
    public Quad9(CircuitBreakerService circuitBreakerService) {
        super(circuitBreakerService);
    }

    @Override
    public @NonNull String getDisplayName() {
        return "Quad9";
    }

    @Override
    public @NonNull String getEndpointName() {
        return "quad9";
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
    protected LookupResult interpret(byte @Nullable [] rawBytes,
                                     @Nullable Map<String, Object> jsonResponse) {
        if (rawBytes == null || rawBytes.length == 0) {
            return LookupResult.FAILED;
        }

        // Quad9 documents a block as NXDOMAIN with an empty authority section (AUTHORITY: 0); a name that
        // does not exist is NXDOMAIN with the zone's SOA (AUTHORITY: 1). Only the RCODE bits are read from
        // the flags byte, so the RA, AD, and CD flags do not change the result.
        boolean blocked = rawBytes.length >= 12
                && (rawBytes[3] & 0x0F) == 3
                && rawBytes[8] == 0 && rawBytes[9] == 0;
        return blocked ? LookupResult.MALICIOUS : LookupResult.ALLOWED;
    }
}
