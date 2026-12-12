package net.foulest.ospreyproxy.handlers;

import jakarta.servlet.http.HttpServletRequest;
import net.foulest.ospreyproxy.util.ErrorUtil;
import net.foulest.ospreyproxy.util.JacksonUtil;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ReportingTestHandlerTest {

    private static final String TOKEN = "12345678-1234-1234-1234-123456789012";

    @Test
    void receiveRejectsInvalidTokensOversizedBodiesAndMalformedJson() {
        ReportingTestHandler handler = handler(10);
        Assertions.assertThat(handler.receive("short", "{}", request(false))).isSameAs(ErrorUtil.RESP_400);
        Assertions.assertThat(handler.receive(TOKEN, "{", request(false))).isSameAs(ErrorUtil.RESP_400);
        Assertions.assertThat(handler.receive(TOKEN, "{} ]},{\"x\":1", request(false))).isSameAs(ErrorUtil.RESP_400);
    }

    @Test
    void receiveCapsTheBodyInUtf8BytesOnOtherwiseValidJson() {
        ReportingTestHandler handler = handler(10);

        // Valid JSON strings, so only the 262,144-byte cap can reject them
        String atLimit = "\"" + "x".repeat(262_142) + "\"";
        Assertions.assertThat(handler.receive(TOKEN, atLimit, request(false)).getStatusCode().value()).isEqualTo(200);
        Assertions.assertThat(handler.receive(TOKEN, "\"" + "x".repeat(262_143) + "\"", request(false)))
                .isSameAs(ErrorUtil.RESP_400);

        // Two-byte characters (U+00E9): under the cap in chars, over it in UTF-8 bytes
        String multibyte = "\"" + String.valueOf((char) 0xE9).repeat(131_072) + "\"";
        Assertions.assertThat(multibyte.length()).isLessThan(262_144);
        Assertions.assertThat(handler.receive(TOKEN, multibyte, request(false))).isSameAs(ErrorUtil.RESP_400);
    }

    @Test
    void receiveRejectsWhitespaceOnlyBodiesSoPollsStayValidJson() {
        ReportingTestHandler handler = handler(10);

        for (String blank : new String[]{" ", " \r\n\t "}) {
            Assertions.assertThat(handler.receive(TOKEN, blank, request(false))).isSameAs(ErrorUtil.RESP_400);
        }

        String poll = handler.poll(TOKEN, request(false)).getBody();
        Assertions.assertThatCode(() -> JacksonUtil.MAPPER.readTree(poll)).doesNotThrowAnyException();
        Assertions.assertThat(JacksonUtil.MAPPER.readTree(poll).toString()).doesNotContain("\"body\"");
    }

    @Test
    void receiveAndPollPreservePayloadAndAuthorizationPresence() {
        ReportingTestHandler handler = handler(10);
        Assertions.assertThat(handler.receive(TOKEN, "{\"event\":\"heartbeat\"}", request(true)).getStatusCode().value())
                .isEqualTo(200);

        ResponseEntity<String> poll = handler.poll(TOKEN, request(false));
        Assertions.assertThat(poll.getBody())
                .contains("\"event\":\"heartbeat\"", "\"authPresent\":true");
        Assertions.assertThat(poll.getHeaders().getCacheControl()).isEqualTo("no-store");
    }

    @Test
    void receiveRetainsOnlyNewestThirtyPayloadsAndRateLimits() {
        ReportingTestHandler handler = handler(100);
        for (int i = 0; i < 31; i++) {
            handler.receive(TOKEN, "{\"number\":" + i + "}", request(false));
        }
        String payloads = handler.poll(TOKEN, request(false)).getBody();
        Assertions.assertThat(payloads).doesNotContain("\"number\":0").contains("\"number\":30");

        ReportingTestHandler limited = handler(1);
        limited.poll(TOKEN, request(false));
        Assertions.assertThat(limited.poll(TOKEN, request(false))).isSameAs(ErrorUtil.RESP_429);
    }

    @Test
    void receiveDropsTheOldestPayloadsOnceASessionExceedsItsByteBudget() {
        ReportingTestHandler handler = handler(100);
        String padding = "x".repeat(250_000);

        // Five ~250 KB payloads exceed the 1 MiB session budget well before the 30-payload cap
        for (int i = 0; i < 5; i++) {
            Assertions.assertThat(handler.receive(TOKEN, "{\"number\":" + i + ",\"pad\":\"" + padding + "\"}",
                    request(false)).getStatusCode().value()).isEqualTo(200);
        }

        String payloads = handler.poll(TOKEN, request(false)).getBody();
        Assertions.assertThat(payloads).doesNotContain("\"number\":0").contains("\"number\":1", "\"number\":4");
    }

    @Test
    void allSessionsTogetherStayWithinTheGlobalCharacterBudget() {
        // Ten sessions may exist, but together they may hold only 3,000,000 characters
        ReportingTestHandler handler = new ReportingTestHandler(30, 10, 1000, 3600, 3_000_000);
        String padding = "x".repeat(250_000);

        // Eight sessions of four ~250 KB payloads each fit their own 1 MiB budget but total ~8M characters
        for (int session = 0; session < 8; session++) {
            for (int i = 0; i < 4; i++) {
                Assertions.assertThat(handler.receive(token(session), "{\"pad\":\"" + padding + "\"}", request(false))
                        .getStatusCode().value()).isEqualTo(200);
            }
        }

        long kept = 0;

        for (int session = 0; session < 8; session++) {
            kept += handler.poll(token(session), request(false)).getBody().length();
        }

        Assertions.assertThat(kept).isLessThanOrEqualTo(3_000_000);
    }

    @Test
    void constructorRejectsBudgetsThatCannotHoldOneFullSession() {
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new ReportingTestHandler(30, 10, 1000, 3600, 1_000_000));
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new ReportingTestHandler(30, 0, 1000, 3600, 33_554_432));

        // A reserved share too large for the cache's int weights
        Assertions.assertThatIllegalArgumentException()
                .isThrownBy(() -> new ReportingTestHandler(30, 1, 1000, 3600, Long.MAX_VALUE));
    }

    private static String token(int session) {
        return "session-token-" + String.format("%04d", session);
    }

    private static ReportingTestHandler handler(long capacity) {
        return new ReportingTestHandler(30, 10, capacity, 3600, 33_554_432);
    }

    private static HttpServletRequest request(boolean authorization) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn("1.1.1.1");
        when(request.getHeader(HttpHeaders.AUTHORIZATION)).thenReturn(authorization ? "Bearer value" : null);
        return request;
    }
}
