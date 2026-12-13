/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.exceptions;

import net.foulest.ospreyproxy.util.ErrorUtil;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;

class StatusCodeExceptionTest {

    @Test
    void rejectionsCarryTheirStatusWithoutCapturingAStackTrace() {
        StatusCodeException exception = new StatusCodeException(ErrorUtil.RESP_429);

        // Every handler reads only the status, so walking the request's deep stack on each rejection is waste
        Assertions.assertThat(exception.getStackTrace()).isEmpty();
        Assertions.assertThat(exception.getStatus()).isSameAs(ErrorUtil.RESP_429);
        Assertions.assertThat(exception.getMessage()).isEqualTo("429");
    }
}
