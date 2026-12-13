/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.filter.RequestContextFilter;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs a request through the embedded Tomcat the application ships with and Spring's
 * {@link RequestContextFilter}, which reads the request locale before any application code.
 */
class AcceptLanguageTest {

    @TempDir
    Path baseDir;

    private Tomcat tomcat;

    @BeforeEach
    void startTomcat() throws LifecycleException {
        tomcat = new Tomcat();
        tomcat.setBaseDir(baseDir.toString());
        tomcat.setPort(0);
        tomcat.getConnector().setProperty("address", "127.0.0.1");

        Context context = tomcat.addContext("", baseDir.toString());
        Tomcat.addServlet(context, "locale", new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
                response.getWriter().write(request.getLocale().toLanguageTag());
            }
        });
        context.addServletMappingDecoded("/", "locale");

        FilterDef filterDef = new FilterDef();
        filterDef.setFilterName("requestContextFilter");
        filterDef.setFilter(new RequestContextFilter());
        context.addFilterDef(filterDef);

        FilterMap filterMap = new FilterMap();
        filterMap.setFilterName("requestContextFilter");
        filterMap.addURLPattern("/*");
        context.addFilterMap(filterMap);

        tomcat.start();
    }

    @AfterEach
    void stopTomcat() throws LifecycleException {
        tomcat.stop();
        tomcat.destroy();
    }

    @Test
    void aBrowserListingManyLanguagesIsServedWithItsFirstLanguage() throws Exception {
        // Browsers send every language the user has added; more than ten must not fail the request
        String acceptLanguage = "en-US," + IntStream.rangeClosed(1, 14)
                .mapToObj(i -> "x" + (char) ('a' + i) + ";q=0." + (i % 9 + 1))
                .collect(Collectors.joining(","));

        HttpResponse<String> response = get(acceptLanguage);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("en-US");
    }

    @Test
    void aShortLanguageListIsStillHonored() throws Exception {
        HttpResponse<String> response = get("fr-FR,fr;q=0.9,en;q=0.8");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("fr-FR");
    }

    private HttpResponse<String> get(String acceptLanguage) throws IOException, InterruptedException {
        int port = tomcat.getConnector().getLocalPort();

        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/"))
                    .header("Accept-Language", acceptLanguage)
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();
            return client.send(request, HttpResponse.BodyHandlers.ofString());
        }
    }
}
