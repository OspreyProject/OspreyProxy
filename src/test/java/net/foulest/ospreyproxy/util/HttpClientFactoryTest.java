/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.util;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.HttpRequestRetryStrategy;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.ConnectionClosedException;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.HttpRequest;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.message.BasicHttpRequest;
import org.apache.hc.core5.http.message.BasicHttpResponse;
import org.apache.hc.core5.http.protocol.BasicHttpContext;
import org.apache.hc.core5.http2.H2Error;
import org.apache.hc.core5.http2.H2StreamResetException;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

class HttpClientFactoryTest {

    @Test
    void staleConnectionRetryOnlyRetriesThePermittedFailuresOnce() throws Exception {
        HttpRequestRetryStrategy retry = retryStrategy();
        HttpRequest request = new BasicHttpRequest("GET", "/");
        BasicHttpContext context = new BasicHttpContext();

        Assertions.assertThat(retry.retryRequest(request, new ConnectionClosedException(), 1, context)).isTrue();
        Assertions.assertThat(retry.retryRequest(request, new ConnectionClosedException(), 2, context)).isFalse();
        Assertions.assertThat(retry.retryRequest(request, new IOException("other"), 1, context)).isFalse();
        Assertions.assertThat(retry.retryRequest(request,
                new H2StreamResetException(H2Error.REFUSED_STREAM, "refused"), 1, context)).isTrue();
        Assertions.assertThat(retry.retryRequest(request,
                new IOException("wrapped", new H2StreamResetException(H2Error.REFUSED_STREAM, "refused")),
                1, context)).isTrue();
        Assertions.assertThat(retry.retryRequest(request,
                new H2StreamResetException(H2Error.CANCEL, "cancelled"), 1, context)).isFalse();
        Assertions.assertThat(retry.retryRequest(new BasicHttpResponse(503), 1, context)).isFalse();
        Assertions.assertThat(retry.getRetryInterval(request, new IOException(), 1, context).toMilliseconds()).isZero();
        Assertions.assertThat(retry.getRetryInterval(new BasicHttpResponse(503), 1, context).toMilliseconds()).isZero();
    }

    @Test
    void factoryCreatesClosableClientsForAllSupportedStacks() throws Exception {
        try (CloseableHttpClient http2 = HttpClientFactory.createHttp2Client(1, 1, 1, 1);
             CloseableHttpClient negotiating = HttpClientFactory.createNegotiatingClient(1, 1, 1, 1);
             CloseableHttpClient http1 = HttpClientFactory.createHttp1Client(1, 1, 1)) {
            Assertions.assertThat(http2).isNotNull();
            Assertions.assertThat(negotiating).isNotNull();
            Assertions.assertThat(http1).isNotNull();
        }
    }

    @Test
    void contentDecodingFailuresDoNotLeakPooledConnections() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/bad", exchange -> {
            // Declared gzip, but the body is not gzip, so decoding fails partway through the exchange
            byte[] body = "not gzip".getBytes(StandardCharsets.US_ASCII);
            exchange.getResponseHeaders().set("Content-Encoding", "gzip");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.createContext("/ok", exchange -> {
            byte[] body = "ok".getBytes(StandardCharsets.US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();

        // A pre-resolved host skips the factory's resolver, which refuses loopback addresses
        HttpHost target = new HttpHost("http", InetAddress.getLoopbackAddress(), "localhost",
                server.getAddress().getPort());

        try (CloseableHttpClient client = HttpClientFactory.createHttp1Client(1, 1, 2)) {
            // One more failed decode than the client's 50 connections per route
            for (int i = 0; i < 51; i++) {
                Assertions.assertThatThrownBy(() -> client.execute(target, new HttpGet("/bad"),
                        response -> EntityUtils.toString(response.getEntity()))).isInstanceOf(IOException.class);
            }

            // A leaked connection per failure would exhaust the route's pool and time this lease out
            String body = client.execute(target, new HttpGet("/ok"),
                    response -> EntityUtils.toString(response.getEntity()));
            Assertions.assertThat(body).isEqualTo("ok");
        } finally {
            server.stop(0);
            ((ExecutorService) server.getExecutor()).shutdownNow();
        }
    }

    private static HttpRequestRetryStrategy retryStrategy() throws Exception {
        Field field = HttpClientFactory.class.getDeclaredField("STALE_CONNECTION_RETRY");
        field.setAccessible(true);
        return (HttpRequestRetryStrategy) field.get(null);
    }
}
