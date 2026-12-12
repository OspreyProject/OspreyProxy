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
package net.foulest.ospreyproxy.util.list;

import org.jspecify.annotations.Nullable;

import java.util.Set;

/**
 * Represents a snapshot of the live, merged list content for a descriptor.
 * <p>
 * This holds only the merged domain set served to lookups. Conditional-fetch ETags are tracked
 * per source URL by {@code LocalListUtil} (a descriptor may aggregate several sources), so there
 * is no single ETag that meaningfully describes the merged snapshot.
 *
 * @param domainSet The set of domains in the snapshot, or null if not yet loaded.
 * @param maxPathSlashes The most {@code '/'} characters in any one entry, so a lookup never checks a
 *                       parent path deeper than anything the set can contain.
 */
record ListSnapshot(@Nullable Set<String> domainSet, int maxPathSlashes) {

    static final ListSnapshot EMPTY = new ListSnapshot(null);

    /**
     * @param domainSet The set of domains in the snapshot, or null if not yet loaded.
     */
    ListSnapshot(@Nullable Set<String> domainSet) {
        this(domainSet, maxSlashes(domainSet));
    }

    /**
     * Counts the most {@code '/'} characters in any entry of the set.
     *
     * @param domainSet The set to scan, or null.
     * @return The highest slash count, or zero for a null or slash-free set.
     */
    private static int maxSlashes(@Nullable Set<String> domainSet) {
        int max = 0;

        if (domainSet != null) {
            for (String entry : domainSet) {
                int slashes = 0;

                for (int i = 0; i < entry.length(); i++) {
                    if (entry.charAt(i) == '/') {
                        slashes++;
                    }
                }

                max = Math.max(max, slashes);
            }
        }
        return max;
    }
}
