package net.foulest.ospreyproxy.handlers;

import com.sun.net.httpserver.HttpServer;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import jakarta.servlet.http.HttpServletRequest;
import net.foulest.ospreyproxy.TestHttpServer;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.*;

class ContactHandlerTest {

    @Test
    void submitValidatesFieldsBeforeExternalWorkAndFailsClosedWithoutMail() {
        ContactHandler handler = handler(2);
        try {
            assertThat(handler.submit(Map.of(), request()).getStatusCode().value()).isEqualTo(400);
            Map<String, Object> valid = Map.of(
                    "category", "general", "name", "Ada", "email", "ADA@example.com",
                    "message", "This is a complete message.", "token", "ignored");
            assertThat(handler.submit(valid, request()).getStatusCode().value()).isEqualTo(503);
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void submitLimitsVerificationEmailsPerRecipientAcrossDifferentNetworks() {
        ContactHandler handler = handler(mock(JdbcTemplate.class), mailSender(), false, "", 50);
        Map<String, Object> victim = Map.of(
                "category", "general", "name", "Ada", "email", "Victim@Example.com",
                "message", "This is a complete message.", "token", "ignored");

        try {
            for (int i = 0; i < 3; i++) {
                assertThat(handler.submit(victim, request("198.51.100." + (10 + i))).getStatusCode().value()).isEqualTo(200);
            }

            // A fourth request for the same address is refused even from a fresh IP
            assertThat(handler.submit(victim, request("198.51.100.99")).getStatusCode().value()).isEqualTo(429);

            Map<String, Object> other = Map.of(
                    "category", "general", "name", "Ada", "email", "someone-else@example.com",
                    "message", "This is a complete message.", "token", "ignored");
            assertThat(handler.submit(other, request("198.51.100.99")).getStatusCode().value()).isEqualTo(200);
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void submitHandlesNullBodiesAndConfiguredMailDelivery() throws Exception {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        JavaMailSender sender = mailSender();
        ContactHandler handler = handler(jdbc, sender, false, "");
        try {
            assertThat(handler.submit(null, request()).getStatusCode().value()).isEqualTo(400);
            Map<String, Object> valid = Map.of(
                    "category", "business", "name", "Ada", "email", "ada@example.com", "company", "Osprey",
                    "message", "This is a complete message.", "token", "ignored");
            assertThat(handler.submit(valid, request()).getStatusCode().value()).isEqualTo(200);
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void verifyUsesTheRateLimitAndHandlesNumericTimestampsAndQuietPruning() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ContactHandler handler = handler(jdbc, null, false, "");
        String token = "C".repeat(43);
        try {
            for (int attempt = 0; attempt < 20; attempt++) {
                assertThat(handler.verify(Map.of("token", "invalid"), request()).getStatusCode().value())
                        .isEqualTo(400);
            }
            assertThat(handler.verify(Map.of("token", "invalid"), request()).getStatusCode().value())
                    .isEqualTo(429);
        } finally {
            handler.shutdown();
        }

        JdbcTemplate numericJdbc = mock(JdbcTemplate.class);
        ContactHandler numericHandler = handler(numericJdbc, null, false, "");
        Map<String, Object> row = new HashMap<>();
        row.put("id", 9L);
        row.put("category", "general");
        row.put("name", "Ada");
        row.put("email", "ada@example.com");
        row.put("company", "");
        row.put("message", "Complete message");
        row.put("created_at", 123L);
        when(numericJdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of(row));
        when(numericJdbc.update(startsWith("UPDATE"), any(Object[].class))).thenReturn(1);
        when(numericJdbc.update(startsWith("DELETE"), any(Object[].class))).thenReturn(0, 0);
        try {
            // Without a mail transport the forward cannot be delivered, so verify does not claim it was
            assertThat(numericHandler.verify(Map.of("token", token), request()).getStatusCode().value())
                    .isEqualTo(503);
            numericHandler.prune();
        } finally {
            numericHandler.shutdown();
        }
    }

    @Test
    void verifyTreatsAMissingBodyAsAnInvalidToken() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ContactHandler handler = handler(jdbc, null, false, "");
        try {
            assertThat(handler.verify(null, request()).getStatusCode().value()).isEqualTo(400);
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void turnstileRequestsCoverRemoteIpResponsesAndTransportFailures() throws Exception {
        HttpClient client = mock(HttpClient.class);
        @SuppressWarnings("unchecked")
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn("{\"success\":true}");
        when(client.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
        ContactHandler handler = handler(mock(JdbcTemplate.class), null, true, "secret", client, executor());
        // X-Real-IP is honored only from a trusted proxy peer (loopback by default)
        HttpServletRequest request = request("127.0.0.1");
        when(request.getHeader("X-Real-IP")).thenReturn(" 2001:db8::1 ");
        try {
            assertThat(invokeInstance(handler, "verifyTurnstile",
                    new Class[]{String.class, HttpServletRequest.class}, "captcha", request)).isEqualTo(true);
            var requestCaptor = ArgumentCaptor.forClass(HttpRequest.class);
            verify(client).send(requestCaptor.capture(), any(HttpResponse.BodyHandler.class));
            assertThat(requestCaptor.getValue().bodyPublisher().orElseThrow().contentLength())
                    .isEqualTo("secret=secret&response=captcha&remoteip=2001%3Adb8%3A%3A1".length());

            // Each hint below fails exactly one check, so only that check can keep remoteip out of the form
            long withoutHint = "secret=secret&response=captcha".length();
            when(request.getHeader("X-Real-IP")).thenReturn("not-an-ip");
            assertThat(sentFormLength(handler, client, request)).as("non-IP characters").isEqualTo(withoutHint);
            when(request.getHeader("X-Real-IP")).thenReturn("1".repeat(46));
            assertThat(sentFormLength(handler, client, request)).as("over 45 characters").isEqualTo(withoutHint);
            when(request.getHeader("X-Real-IP")).thenReturn("1".repeat(45));
            assertThat(sentFormLength(handler, client, request)).as("exactly 45 characters")
                    .isEqualTo(withoutHint + "&remoteip=".length() + 45);
            when(request.getRemoteAddr()).thenReturn("8.8.8.8");
            when(request.getHeader("X-Real-IP")).thenReturn("2001:db8::1");
            assertThat(sentFormLength(handler, client, request)).as("untrusted peer").isEqualTo(withoutHint);
            when(request.getRemoteAddr()).thenReturn("127.0.0.1");

            when(response.statusCode()).thenReturn(400);
            assertThat(invokeInstance(handler, "verifyTurnstile",
                    new Class[]{String.class, HttpServletRequest.class}, "captcha", request)).isEqualTo(false);
        } finally {
            handler.shutdown();
        }

        ContactHandler blankToken = handler(mock(JdbcTemplate.class), null, true, "secret", mock(HttpClient.class), executor());
        try {
            assertThat(invokeInstance(blankToken, "verifyTurnstile",
                    new Class[]{String.class, HttpServletRequest.class}, "", request())).isEqualTo(false);
        } finally {
            blankToken.shutdown();
        }

        HttpClient interruptedClient = mock(HttpClient.class);
        when(interruptedClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new InterruptedException("interrupted"));
        ContactHandler interrupted = handler(mock(JdbcTemplate.class), null, true, "secret", interruptedClient, executor());
        try {
            assertThat(invokeInstance(interrupted, "verifyTurnstile",
                    new Class[]{String.class, HttpServletRequest.class}, "captcha", request())).isEqualTo(false);
            assertThat(Thread.interrupted()).isTrue();
        } finally {
            interrupted.shutdown();
            Thread.interrupted();
        }

        HttpClient failedClient = mock(HttpClient.class);
        when(failedClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new IOException("unavailable"));
        ContactHandler failed = handler(mock(JdbcTemplate.class), null, true, "secret", failedClient, executor());
        try {
            assertThat(invokeInstance(failed, "verifyTurnstile",
                    new Class[]{String.class, HttpServletRequest.class}, "captcha", request())).isEqualTo(false);
        } finally {
            failed.shutdown();
        }
    }

    @Test
    void emailHelpersHandleConfiguredAndMissingSendersAndShutdownOutcomes() throws Exception {
        ContactHandler missingSender = handler(mock(JdbcTemplate.class), null, false, "");
        try {
            invokeInstance(missingSender, "sendVerificationEmail",
                    new Class[]{String.class, String.class}, "ada@example.com", "token");
            invokeInstance(missingSender, "forwardToSupport",
                    new Class[]{String.class, String.class, String.class, String.class, String.class, long.class},
                    "general", "Ada", "ada@example.com", "", "Message", 1L);
        } finally {
            missingSender.shutdown();
        }

        JavaMailSender sender = mailSender();
        ContactHandler configuredSender = handler(mock(JdbcTemplate.class), sender, false, "");
        try {
            invokeInstance(configuredSender, "sendVerificationEmail",
                    new Class[]{String.class, String.class}, "ada@example.com", "token");
            invokeInstance(configuredSender, "forwardToSupport",
                    new Class[]{String.class, String.class, String.class, String.class, String.class, long.class},
                    "general", "Ada", "ada@example.com", "", "Message", 1L);
            invokeInstance(configuredSender, "forwardToSupport",
                    new Class[]{String.class, String.class, String.class, String.class, String.class, long.class},
                    "business", "Ada", "ada@example.com", "Osprey", "Message", 1L);
            verify(sender, times(3)).send(any(MimeMessage.class));
        } finally {
            configuredSender.shutdown();
        }

        ThreadPoolExecutor timedOutExecutor = mock(ThreadPoolExecutor.class);
        when(timedOutExecutor.awaitTermination(10, TimeUnit.SECONDS)).thenReturn(false);
        when(timedOutExecutor.shutdownNow()).thenReturn(new ArrayList<>());
        ContactHandler timedOut = handler(mock(JdbcTemplate.class), null, false, "", mock(HttpClient.class), timedOutExecutor);
        timedOut.shutdown();
        verify(timedOutExecutor).shutdownNow();

        ThreadPoolExecutor interruptedExecutor = mock(ThreadPoolExecutor.class);
        when(interruptedExecutor.awaitTermination(10, TimeUnit.SECONDS))
                .thenThrow(new InterruptedException("interrupted"));
        ContactHandler interrupted = handler(mock(JdbcTemplate.class), null, false, "", mock(HttpClient.class), interruptedExecutor);
        try {
            interrupted.shutdown();
            assertThat(Thread.interrupted()).isTrue();
            verify(interruptedExecutor).shutdownNow();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void submitRateLimitsAfterValidationAndVerifyRejectsUnknownOrReplayedTokens() {
        ContactHandler handler = handler(1);
        try {
            Map<String, Object> valid = Map.of(
                    "category", "general", "name", "Ada", "email", "ada@example.com",
                    "message", "This is a complete message.", "token", "ignored");
            assertThat(handler.submit(valid, request()).getStatusCode().value()).isEqualTo(503);
            assertThat(handler.submit(valid, request()).getStatusCode().value()).isEqualTo(429);
            assertThat(handler.verify(Map.of("token", "bad"), request()).getStatusCode().value()).isEqualTo(400);
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void privateNormalizersValidationAndEscapingCoverBoundaryCases() throws Exception {
        assertThat(invoke("cleanLine", new Class[]{Object.class, int.class}, " a\u0000b ", 10)).isEqualTo("a b");
        assertThat(invoke("cleanLine", new Class[]{Object.class, int.class}, "abcdef", 3)).isEqualTo("abc");
        assertThat(invoke("cleanBlock", new Class[]{Object.class, int.class}, "a\u0000b\nc", 20)).isEqualTo("a b\nc");
        assertThat(invoke("esc", new Class[]{String.class}, "<&\"'")).isEqualTo("&lt;&amp;&quot;&#39;");
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "unknown", "Name", "name@example.com", "", "long enough")).isNotNull();
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "business", "Name", "name@example.com", "", "long enough")).isNotNull();
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "general", "Name", "name@example.com", "", "long enough")).isNull();
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "general", "", "name@example.com", "", "long enough")).isNotNull();
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "general", "Name", "invalid", "", "long enough")).isNotNull();
        for (String malformed : new String[]{"john..doe@example.com", "john.@example.com", ".john@example.com"}) {
            assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                    "general", "Name", malformed, "", "long enough")).isNotNull();
        }
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "general", "Name", "", "", "long enough")).isNotNull();
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "msp", "Name", "name@example.com", "", "long enough")).isNotNull();
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "business", "Name", "name@example.com", "Osprey", "long enough")).isNull();
        assertThat(invoke("validate", new Class[]{String.class, String.class, String.class, String.class, String.class},
                "general", "Name", "name@example.com", "", "short")).isNotNull();
        assertThat(invoke("cleanBlock", new Class[]{Object.class, int.class}, "abcdef", 3)).isEqualTo("abc");
        for (String malformedDomain : new String[]{"a@localhost", "a@.com", "a@b.c", "a@.b.com", "a@b..com", "a@b.com."}) {
            assertThat(invoke("isValidEmail", new Class[]{String.class}, malformedDomain))
                    .as(malformedDomain).isEqualTo(false);
        }
        assertThat(invoke("isValidEmail", new Class[]{String.class}, "a@b.co")).isEqualTo(true);
        assertThat(invoke("isIpLiteral", new Class[]{String.class}, "")).isEqualTo(false);
        assertThat(invoke("isIpLiteral", new Class[]{String.class}, "2001:db8:A.1")).isEqualTo(true);
        assertThat(invoke("isIpLiteral", new Class[]{String.class}, "127.0.0.x")).isEqualTo(false);
        assertThat(invoke("randomToken", new Class[]{}).toString()).hasSize(43);
        assertThat(invoke("sha256", new Class[]{String.class}, "value"))
                .isEqualTo("cd42404d52ad55ccfa9aca4adc828aa5800ad9d385a0671fbcbf724118320619");
    }

    @Test
    void submitFailsClosedWhenTurnstileIsEnabledWithoutASecret() {
        ContactHandler handler = handler(mock(JdbcTemplate.class), null, true, "");
        try {
            Map<String, Object> valid = Map.of(
                    "category", "general", "name", "Ada", "email", "ada@example.com",
                    "message", "This is a complete message.", "token", "captcha");
            assertThat(handler.submit(valid, request()).getStatusCode().value()).isEqualTo(403);
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void verifyConsumesAValidTokenAndHandlesRowsThatLackANumericTimestamp() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ContactHandler handler = handler(jdbc, mailSender(), false, "");
        String token = "A".repeat(43);
        Map<String, Object> row = new HashMap<>();
        row.put("id", 7L);
        row.put("category", "general");
        row.put("name", "Ada");
        row.put("email", "ada@example.com");
        row.put("company", "");
        row.put("message", "Complete message");
        row.put("created_at", "unknown");
        when(jdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of(row));
        when(jdbc.update(startsWith("UPDATE"), any(Object[].class))).thenReturn(1);
        try {
            assertThat(handler.verify(Map.of("token", token), request()).getBody())
                    .containsEntry("ok", true);
            verify(jdbc).update(startsWith("UPDATE"), any(Object[].class));
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void verifyRejectsMissingAndContendedDatabaseRowsAndPrunesBothRetentionGroups() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ContactHandler handler = handler(jdbc, null, false, "");
        String token = "B".repeat(43);
        try {
            when(jdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of());
            assertThat(handler.verify(Map.of("token", token), request()).getStatusCode().value()).isEqualTo(400);

            Map<String, Object> row = Map.of(
                    "id", 8L, "category", "general", "name", "Ada", "email", "ada@example.com",
                    "company", "Osprey", "message", "Complete message", "created_at", 1L);
            when(jdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of(row));
            when(jdbc.update(startsWith("UPDATE"), any(Object[].class))).thenReturn(0);
            assertThat(handler.verify(Map.of("token", token), request()).getStatusCode().value()).isEqualTo(400);

            when(jdbc.update(startsWith("DELETE"), any(Object[].class))).thenReturn(1, 2);
            handler.prune();
            verify(jdbc, times(2)).update(startsWith("DELETE"), any(Object[].class));
        } finally {
            handler.shutdown();
        }
    }

    @Test
    void containsMailDeliveryFailures() throws Exception {
        JavaMailSender sender = mock(JavaMailSender.class);
        when(sender.createMimeMessage()).thenThrow(new IllegalStateException("offline"));
        @SuppressWarnings("unchecked")
        ObjectProvider<JavaMailSender> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(sender);
        ThreadPoolExecutor executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(1));
        ContactHandler handler = new ContactHandler(mock(JdbcTemplate.class), provider, "from@example.com",
                "to@example.com", "https://site.example", false, "", "http://unused", 5, 1, 1,
                mock(HttpClient.class), executor);
        invokeOn(handler, "sendVerificationEmail", new Class[]{String.class, String.class},
                "to@example.com", "token");
        invokeOn(handler, "forwardToSupport",
                new Class[]{String.class, String.class, String.class, String.class, String.class, long.class},
                "other", "Name", "to@example.com", "", "Message", 1L);
        executor.shutdownNow();
    }

    @Test
    void rejectsMailTasksWhenTheProductionQueueIsFull() throws Exception {
        @SuppressWarnings("unchecked")
        ObjectProvider<JavaMailSender> provider = mock(ObjectProvider.class);
        ContactHandler handler = new ContactHandler(mock(JdbcTemplate.class), provider,
                "from@example.com", "to@example.com", "https://site.example", false, "",
                "http://unused", 1L, 1L, 1L);

        Field field = ContactHandler.class.getDeclaredField("mailExecutor");
        field.setAccessible(true);
        ThreadPoolExecutor executor = (ThreadPoolExecutor) field.get(handler);

        try {
            AtomicBoolean ran = new AtomicBoolean();
            assertThatThrownBy(() -> executor.getRejectedExecutionHandler()
                    .rejectedExecution(() -> ran.set(true), executor))
                    .isInstanceOf(RejectedExecutionException.class);
            assertThat(ran).isFalse();
            assertThat(executor.getQueue()).isEmpty();
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void verifyRestoresTheSubmissionWhenTheForwardFails() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        JavaMailSender sender = mock(JavaMailSender.class);
        when(sender.createMimeMessage()).thenThrow(new IllegalStateException("offline"));
        ContactHandler handler = handler(jdbc, sender, false, "");
        Map<String, Object> row = Map.of(
                "id", 9L, "category", "general", "name", "Ada", "email", "ada@example.com",
                "company", "", "message", "Complete message", "created_at", 1L);
        when(jdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of(row));
        when(jdbc.update(startsWith("UPDATE"), any(Object[].class))).thenReturn(1);

        // The page shows "Message delivered" for any 2xx, so a failed forward must not answer 200
        ResponseEntity<Map<String, Object>> response = handler.verify(Map.of("token", "C".repeat(43)), request());
        handler.shutdown();

        assertThat(response.getStatusCode().value()).isEqualTo(503);
        assertThat(response.getBody()).containsKey("error");
        verify(jdbc).update(contains("SET verified_at = 0, token_hash = ?"), any(Object[].class));
    }

    @Test
    void verifyAnswersOnceTheWaitEndsWhileTheForwardIsStillSending() throws Exception {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        JavaMailSender sender = mailSender();
        CountDownLatch release = new CountDownLatch(1);
        doAnswer(invocation -> {
            release.await(10, TimeUnit.SECONDS);
            return null;
        }).when(sender).send(any(MimeMessage.class));
        ContactHandler handler = handler(jdbc, sender, false, "");
        handler.forwardWait = Duration.ofMillis(50);
        Map<String, Object> row = Map.of(
                "id", 12L, "category", "general", "name", "Ada", "email", "ada@example.com",
                "company", "", "message", "Complete message", "created_at", 1L);
        when(jdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of(row));
        when(jdbc.update(startsWith("UPDATE"), any(Object[].class))).thenReturn(1);

        try {
            // A slow send is most likely still on its way, so the sender is not told to retry
            assertThat(handler.verify(Map.of("token", "F".repeat(43)), request()).getStatusCode().value()).isEqualTo(200);

            // Interrupted while waiting: the interrupt is kept and the request still answers
            Thread.currentThread().interrupt();
            assertThat(handler.verify(Map.of("token", "G".repeat(43)), request()).getStatusCode().value()).isEqualTo(200);
            assertThat(Thread.interrupted()).isTrue();
        } finally {
            Thread.interrupted();
            release.countDown();
            handler.shutdown();
        }

        verify(jdbc, never()).update(contains("SET verified_at = 0, token_hash = ?"), any(Object[].class));
    }

    @Test
    void submitAcceptsPlusAddressedAndApostropheAddresses() {
        for (String email : new String[]{"user+tag@gmail.com", "o'brien@example.com"}) {
            ContactHandler handler = handler(mock(JdbcTemplate.class), null, false, "");
            Map<String, Object> body = new HashMap<>(validSubmission());
            body.put("email", email);

            try {
                // No mail transport is configured here, so an accepted address reaches the 503 that follows validation
                ResponseEntity<Map<String, Object>> response = handler.submit(body, request());
                assertThat(response.getStatusCode().value()).as(email).isEqualTo(503);
            } finally {
                handler.shutdown();
            }
        }
    }

    @Test
    void verifyRestoresTheSubmissionAndReportsBusyWhenTheMailQueueRejects() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ThreadPoolExecutor full = mock(ThreadPoolExecutor.class);
        doThrow(new RejectedExecutionException("full"))
                .when(full).execute(any(Runnable.class));
        ContactHandler handler = handler(jdbc, mailSender(), false, "", mock(HttpClient.class), full);
        Map<String, Object> row = Map.of(
                "id", 10L, "category", "general", "name", "Ada", "email", "ada@example.com",
                "company", "", "message", "Complete message", "created_at", 1L);
        when(jdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of(row));
        when(jdbc.update(startsWith("UPDATE"), any(Object[].class))).thenReturn(1);

        assertThat(handler.verify(Map.of("token", "D".repeat(43)), request()).getStatusCode().value()).isEqualTo(503);
        verify(jdbc).update(contains("SET verified_at = 0, token_hash = ?"), any(Object[].class));
    }

    @Test
    void reportsUnavailableDigestAlgorithm() throws Exception {
        Method sha256 = ContactHandler.class.getDeclaredMethod("sha256", String.class);
        sha256.setAccessible(true);

        try (MockedStatic<MessageDigest> digests = mockStatic(MessageDigest.class)) {
            digests.when(() -> MessageDigest.getInstance("SHA-256"))
                    .thenThrow(new NoSuchAlgorithmException("missing"));

            assertThatThrownBy(() -> sha256.invoke(null, "value"))
                    .isInstanceOf(InvocationTargetException.class)
                    .hasCauseInstanceOf(IllegalStateException.class);
        }
    }

    private static void invokeOn(Object target, String name, Class<?>[] types, Object... args) throws Exception {
        Method method = target.getClass().getDeclaredMethod(name, types);
        method.setAccessible(true);
        method.invoke(target, args);
    }

    @Test
    void submitRemovesTheRowAndRefundsTheRecipientQuotaWhenTheVerificationEmailFails() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        JavaMailSender sender = mailSender();
        doThrow(new MailSendException("smtp down"))
                .when(sender).send(any(MimeMessage.class));
        ThreadPoolExecutor direct = mock(ThreadPoolExecutor.class);
        doAnswer(invocation -> {
            invocation.<Runnable>getArgument(0).run();
            return null;
        }).when(direct).execute(any(Runnable.class));
        ContactHandler handler = handler(jdbc, sender, false, "", mock(HttpClient.class), direct);
        Map<String, Object> body = Map.of(
                "category", "general", "name", "Ada", "email", "ada@example.com",
                "message", "This is a complete message.", "token", "ignored");

        // More attempts than the per-recipient quota of 3 all succeed, since each failed send is refunded
        for (int i = 0; i < 4; i++) {
            assertThat(handler.submit(body, request("198.51.100." + (10 + i))).getStatusCode().value()).isEqualTo(200);
        }

        verify(jdbc, times(4)).update(startsWith("DELETE FROM contact_submissions"), any(Object[].class));
    }

    @Test
    void submitStillAnswersWhenTheUndeliverableRowCannotBeRemoved() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.update(startsWith("DELETE FROM contact_submissions"), any(Object[].class)))
                .thenThrow(new DataAccessResourceFailureException("locked"));
        JavaMailSender sender = mailSender();
        doThrow(new MailSendException("smtp down")).when(sender).send(any(MimeMessage.class));
        ThreadPoolExecutor direct = mock(ThreadPoolExecutor.class);
        doAnswer(invocation -> {
            invocation.<Runnable>getArgument(0).run();
            return null;
        }).when(direct).execute(any(Runnable.class));
        ContactHandler handler = handler(jdbc, sender, false, "", mock(HttpClient.class), direct);

        assertThat(handler.submit(validSubmission(), request()).getStatusCode().value()).isEqualTo(200);
        verify(jdbc).update(startsWith("DELETE FROM contact_submissions"), any(Object[].class));
    }

    @Test
    void submitRemovesTheRowAndReportsBusyWhenTheMailQueueRejects() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ThreadPoolExecutor full = mock(ThreadPoolExecutor.class);
        doThrow(new RejectedExecutionException("full")).when(full).execute(any(Runnable.class));
        ContactHandler handler = handler(jdbc, mailSender(), false, "", mock(HttpClient.class), full);

        assertThat(handler.submit(validSubmission(), request()).getStatusCode().value()).isEqualTo(503);
        verify(jdbc).update(startsWith("DELETE FROM contact_submissions"), any(Object[].class));
    }

    @Test
    void verifyStillReportsBusyWhenTheClaimedRowCannotBeRestored() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ThreadPoolExecutor full = mock(ThreadPoolExecutor.class);
        doThrow(new RejectedExecutionException("full")).when(full).execute(any(Runnable.class));
        ContactHandler handler = handler(jdbc, mailSender(), false, "", mock(HttpClient.class), full);
        Map<String, Object> row = Map.of(
                "id", 11L, "category", "general", "name", "Ada", "email", "ada@example.com",
                "company", "", "message", "Complete message", "created_at", 1L);
        when(jdbc.queryForList(startsWith("SELECT"), any(Object[].class))).thenReturn(List.of(row));
        when(jdbc.update(startsWith("UPDATE"), any(Object[].class))).thenReturn(1);
        when(jdbc.update(contains("SET verified_at = 0, token_hash = ?"), any(Object[].class)))
                .thenThrow(new DataAccessResourceFailureException("locked"));

        assertThat(handler.verify(Map.of("token", "E".repeat(43)), request()).getStatusCode().value()).isEqualTo(503);
        verify(jdbc).update(contains("SET verified_at = 0, token_hash = ?"), any(Object[].class));
    }

    @Test
    @SuppressWarnings("unchecked")
    void turnstileVerificationSlowerThanTheConfiguredTimeoutIsRejected() throws Exception {
        // Siteverify would succeed, but only after the configured one-second timeout has passed
        HttpServer server = TestHttpServer.start(TestHttpServer.respondAfter(2500, 200, "{\"success\":true}"));

        try {
            JavaMailSender sender = mailSender();
            ObjectProvider<JavaMailSender> senderProvider = mock(ObjectProvider.class);
            when(senderProvider.getIfAvailable()).thenReturn(sender);
            ContactHandler handler = new ContactHandler(mock(JdbcTemplate.class), senderProvider,
                    "from@example.com", "support@example.com", "https://osprey.ac", true, "secret",
                    TestHttpServer.url(server), 1, 5, 900);

            assertThat(handler.submit(validSubmission(), request()).getStatusCode().value()).isEqualTo(403);
        } finally {
            server.stop(0);
        }
    }

    private static Map<String, Object> validSubmission() {
        return Map.of("category", "general", "name", "Ada", "email", "ada@example.com",
                "message", "This is a complete message.", "token", "ignored");
    }

    @SuppressWarnings("unchecked")
    private static ContactHandler handler(long capacity) {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        return handler(jdbc, null, false, "", capacity);
    }

    @SuppressWarnings("unchecked")
    private static ContactHandler handler(JdbcTemplate jdbc, JavaMailSender sender, boolean turnstileEnabled,
                                          String turnstileSecret) {
        return handler(jdbc, sender, turnstileEnabled, turnstileSecret, 2);
    }

    @SuppressWarnings("unchecked")
    private static ContactHandler handler(JdbcTemplate jdbc, JavaMailSender sender, boolean turnstileEnabled,
                                          String turnstileSecret, long capacity) {
        ObjectProvider<JavaMailSender> senderProvider = mock(ObjectProvider.class);
        when(senderProvider.getIfAvailable()).thenReturn(sender);
        return new ContactHandler(jdbc, senderProvider, " from@example.com ", " support@example.com ",
                "https://osprey.ac/", turnstileEnabled, turnstileSecret, "http://unused", 1, capacity, 3600);
    }

    @SuppressWarnings("unchecked")
    private static ContactHandler handler(JdbcTemplate jdbc, JavaMailSender sender, boolean turnstileEnabled,
                                          String turnstileSecret, HttpClient client, ThreadPoolExecutor executor) {
        ObjectProvider<JavaMailSender> senderProvider = mock(ObjectProvider.class);
        when(senderProvider.getIfAvailable()).thenReturn(sender);
        return new ContactHandler(jdbc, senderProvider, "from@example.com", "support@example.com",
                "https://osprey.ac", turnstileEnabled, turnstileSecret, "http://unused", 7, 2, 3600,
                client, executor);
    }

    private static ThreadPoolExecutor executor() {
        return new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(1));
    }

    private static JavaMailSender mailSender() {
        JavaMailSender sender = mock(JavaMailSender.class);
        when(sender.createMimeMessage()).thenAnswer(ignored -> new MimeMessage(Session.getInstance(new Properties())));
        return sender;
    }

    private static HttpServletRequest request() {
        return request("8.8.8.8");
    }

    private static HttpServletRequest request(String remoteAddress) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn(remoteAddress);
        return request;
    }

    private static Object invoke(String name, Class<?>[] types, Object... args) throws Exception {
        Method method = ContactHandler.class.getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method.invoke(null, args);
    }

    private static Object invokeInstance(Object target, String name, Class<?>[] types, Object... args) throws Exception {
        Method method = target.getClass().getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method.invoke(target, args);
    }

    private static long sentFormLength(ContactHandler handler, HttpClient client, HttpServletRequest request)
            throws Exception {
        assertThat(invokeInstance(handler, "verifyTurnstile",
                new Class[]{String.class, HttpServletRequest.class}, "captcha", request)).isEqualTo(true);
        ArgumentCaptor<HttpRequest> sent = ArgumentCaptor.forClass(HttpRequest.class);
        verify(client, atLeastOnce()).send(sent.capture(), any(HttpResponse.BodyHandler.class));
        return sent.getValue().bodyPublisher().orElseThrow().contentLength();
    }
}
