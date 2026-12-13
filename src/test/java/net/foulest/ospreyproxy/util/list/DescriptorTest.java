/*
 * Copyright (C) 2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package net.foulest.ospreyproxy.util.list;

import net.foulest.ospreyproxy.result.LookupResult;
import org.junit.jupiter.api.Test;
import sun.misc.Unsafe;

import java.lang.reflect.Field;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DescriptorTest {

    // Key tests point AA419 at this variable and value instead of a real one, so a failing assertion
    // can never print a secret from the developer's or CI runner's environment
    private static final String SYNTHETIC_KEY_VARIABLE = "OSPREYPROXY_DESCRIPTOR_SYNTHETIC_KEY_TEST";
    private static final String SYNTHETIC_KEY = "synthetic-test-key-0123";

    @Test
    void descriptorMetadataMatchesTheConfiguredFeeds() {
        assertThat(Descriptor.values())
                .extracting(Descriptor::getEndpointName)
                .containsExactlyInAnyOrder(
                        "aa419", "openphish", "phishunt-io", "red-flag-domains",
                        "sinking-yachts", "validin"
                );
        assertThat(Descriptor.AA419.getFormat()).isEqualTo(Format.JSON);
        assertThat(Descriptor.AA419.getShortName()).isEqualTo("AA419");
        assertThat(Descriptor.AA419.getResultType()).isEqualTo(LookupResult.MALICIOUS);
        assertThat(Descriptor.AA419.getRefreshIntervalSeconds()).isEqualTo(300L);
        assertThat(Descriptor.AA419.isAccumulate()).isTrue();
        assertThat(Descriptor.AA419.getAuthHeaderName()).isEqualTo("Auth-API-Id");
        assertThat(Descriptor.AA419.getJsonObjectField()).isEqualTo("Url");
        assertThat(Descriptor.AA419.isGithubApi()).isFalse();
        assertThat(Descriptor.VALIDIN.getUrls()).hasSize(8);
        assertThat(Descriptor.OPEN_PHISH.getFormat()).isEqualTo(Format.TEXT);
        assertThat(Descriptor.OPEN_PHISH.isGithubApi()).isTrue();
        assertThat(Descriptor.OPEN_PHISH.isAccumulate()).isFalse();
        assertThat(Descriptor.AA419.getApiKeyEnvVar()).isEqualTo("AA419_API_KEY");
    }

    @Test
    void descriptorsWithoutKeysReturnIndependentResolvedUrlCopies() {
        List<String> resolved = Descriptor.PHISHUNT_IO.getResolvedUrls();

        assertThat(resolved).containsExactly("https://phishunt.io/feed.txt");
        resolved.add("https://local.test/extra");

        assertThat(Descriptor.PHISHUNT_IO.getResolvedUrls())
                .containsExactly("https://phishunt.io/feed.txt");
    }

    @Test
    void redactUrlMasksTheApiKeyAndLeavesKeylessUrlsUntouched() {
        assertThat(Descriptor.PHISHUNT_IO.redactUrl("https://phishunt.io/feed.txt"))
                .isEqualTo("https://phishunt.io/feed.txt");

        withSyntheticKey(() -> assertThat(Descriptor.AA419.redactUrl("https://x.test/" + SYNTHETIC_KEY + "/hostfile.txt"))
                .doesNotContain(SYNTHETIC_KEY).contains("***"));
    }

    @Test
    void keyDependentDescriptorsReflectTheProcessEnvironment() {
        withSyntheticKey(() -> {
            assertThat(Descriptor.AA419.getResolvedUrls())
                    .isEqualTo(expectedResolvedUrls(Descriptor.AA419));
            assertThat(Descriptor.AA419.getAuthHeaderValue())
                    .isEqualTo(expectedHeaderValue(Descriptor.AA419));
        });
    }

    @Test
    void configuredKeyResolvesUrlsAndAuthenticationHeader() {
        withSyntheticKey(() -> {
            assertThat(Descriptor.AA419.getAuthHeaderValue()).isEqualTo(SYNTHETIC_KEY);
            assertThat(Descriptor.AA419.getResolvedUrls()).isEqualTo(Descriptor.AA419.getUrls());
        });
    }

    @Test
    void redactReplacesTheResolvedKeyAndLeavesKeylessDescriptorsUntouched() {
        withSyntheticKey(() -> {
            String leaked = "https://x.test/" + SYNTHETIC_KEY + "/list";
            assertThat(Descriptor.AA419.redact(leaked))
                    .doesNotContain(SYNTHETIC_KEY)
                    .contains("%api_key%");
            assertThat(Descriptor.AA419.redact("Timeout for " + leaked))
                    .doesNotContain(SYNTHETIC_KEY);
            assertThat(Descriptor.AA419.redactUrl(leaked))
                    .doesNotContain(SYNTHETIC_KEY)
                    .contains("***");
        });

        assertThat(Descriptor.OPEN_PHISH.redact("https://example.test/list")).isEqualTo("https://example.test/list");
    }

    @Test
    void descriptorsWithoutAuthenticationConfigurationHaveNoHeaderValue() {
        assertThat(Descriptor.OPEN_PHISH.getAuthHeaderValue()).isNull();
    }

    @Test
    void missingAndBlankKeyConfigurationSuppressesAuthenticationAndFetches() {
        String blankKeyVariable = "OSPREYPROXY_DESCRIPTOR_BLANK_KEY_TEST";
        Map<String, String> environment = mutableEnvironment();
        Map<String, String> caseInsensitiveEnvironment = caseInsensitiveEnvironment();
        String originalBlankKeyValue = environment.put(blankKeyVariable, " ");
        String originalCaseInsensitiveBlankKeyValue =
                caseInsensitiveEnvironment.put(blankKeyVariable, " ");
        String originalAa419KeyVariable = instanceField(Descriptor.AA419, "apiKeyEnvVar");

        try {
            setInstanceField(Descriptor.AA419, "apiKeyEnvVar", null);
            assertThat(Descriptor.AA419.getAuthHeaderValue()).isNull();

            setInstanceField(Descriptor.AA419, "apiKeyEnvVar", blankKeyVariable);

            assertThat(Descriptor.AA419.getAuthHeaderValue()).isNull();
            assertThat(Descriptor.AA419.getResolvedUrls()).isEmpty();
            assertThat(Descriptor.AA419.redact("https://x.test/ /list")).isEqualTo("https://x.test/ /list");
            assertThat(Descriptor.AA419.redactUrl("https://x.test/ /list")).isEqualTo("https://x.test/ /list");

            setInstanceField(Descriptor.AA419, "apiKeyEnvVar", "OSPREYPROXY_DESCRIPTOR_UNSET_KEY_TEST");

            assertThat(Descriptor.AA419.redact("https://x.test/list")).isEqualTo("https://x.test/list");
            assertThat(Descriptor.AA419.redactUrl("https://x.test/list")).isEqualTo("https://x.test/list");
        } finally {
            setInstanceField(Descriptor.AA419, "apiKeyEnvVar", originalAa419KeyVariable);

            if (originalBlankKeyValue == null) {
                environment.remove(blankKeyVariable);
            } else {
                environment.put(blankKeyVariable, originalBlankKeyValue);
            }

            if (originalCaseInsensitiveBlankKeyValue == null) {
                caseInsensitiveEnvironment.remove(blankKeyVariable);
            } else {
                caseInsensitiveEnvironment.put(blankKeyVariable, originalCaseInsensitiveBlankKeyValue);
            }
        }
    }

    /**
     * Runs a check with AA419 reading {@link #SYNTHETIC_KEY} from {@link #SYNTHETIC_KEY_VARIABLE}, then
     * restores the descriptor and both environment views.
     */
    private static void withSyntheticKey(Runnable check) {
        Map<String, String> environment = mutableEnvironment();
        Map<String, String> caseInsensitiveEnvironment = caseInsensitiveEnvironment();
        String originalValue = environment.put(SYNTHETIC_KEY_VARIABLE, SYNTHETIC_KEY);
        String originalCaseInsensitiveValue = caseInsensitiveEnvironment.put(SYNTHETIC_KEY_VARIABLE, SYNTHETIC_KEY);
        String originalAa419KeyVariable = instanceField(Descriptor.AA419, "apiKeyEnvVar");

        try {
            setInstanceField(Descriptor.AA419, "apiKeyEnvVar", SYNTHETIC_KEY_VARIABLE);
            check.run();
        } finally {
            setInstanceField(Descriptor.AA419, "apiKeyEnvVar", originalAa419KeyVariable);
            restore(environment, originalValue);
            restore(caseInsensitiveEnvironment, originalCaseInsensitiveValue);
        }
    }

    private static void restore(Map<String, String> environment, String originalValue) {
        if (originalValue == null) {
            environment.remove(SYNTHETIC_KEY_VARIABLE);
        } else {
            environment.put(SYNTHETIC_KEY_VARIABLE, originalValue);
        }
    }

    private static List<String> expectedResolvedUrls(Descriptor descriptor) {
        String key = System.getenv(descriptor.getApiKeyEnvVar());

        if (key == null || key.isBlank()) {
            return List.of();
        }
        return descriptor.getUrls().stream()
                .map(url -> url.replace("%api_key%", key))
                .toList();
    }

    private static String expectedHeaderValue(Descriptor descriptor) {
        String key = System.getenv(descriptor.getApiKeyEnvVar());
        return key == null || key.isBlank() || descriptor.getAuthHeaderName() == null ? null : key;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> mutableEnvironment() {
        try {
            Map<String, String> environment = System.getenv();
            Field field = environment.getClass().getDeclaredField("m");
            return (Map<String, String>) UNSAFE.getObject(environment, UNSAFE.objectFieldOffset(field));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not access the process environment", e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> caseInsensitiveEnvironment() {
        try {
            Class<?> processEnvironment = Class.forName("java.lang.ProcessEnvironment");
            Field field = processEnvironment.getDeclaredField("theCaseInsensitiveEnvironment");
            return (Map<String, String>) UNSAFE.getObject(UNSAFE.staticFieldBase(field),
                    UNSAFE.staticFieldOffset(field));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not access the case-insensitive process environment", e);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T instanceField(Descriptor descriptor, String name) {
        try {
            Field field = Descriptor.class.getDeclaredField(name);
            field.setAccessible(true);
            return (T) UNSAFE.getObject(descriptor, UNSAFE.objectFieldOffset(field));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not read Descriptor." + name, e);
        }
    }

    private static void setInstanceField(Descriptor descriptor, String name, Object value) {
        try {
            Field field = Descriptor.class.getDeclaredField(name);
            field.setAccessible(true);
            UNSAFE.putObject(descriptor, UNSAFE.objectFieldOffset(field), value);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not set Descriptor." + name, e);
        }
    }

    private static final Unsafe UNSAFE = unsafe();

    private static Unsafe unsafe() {
        try {
            Field field = Unsafe.class.getDeclaredField("theUnsafe");
            field.setAccessible(true);
            return (Unsafe) field.get(null);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Could not obtain Unsafe", e);
        }
    }
}
