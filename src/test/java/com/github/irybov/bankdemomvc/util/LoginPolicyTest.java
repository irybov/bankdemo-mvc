package com.github.irybov.bankdemomvc.util;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Collections;

import org.junit.jupiter.api.Test;

class LoginPolicyTest {

    @Test
    void shouldLock_onlyFromThreeFailures() {
        assertThat(LoginPolicy.shouldLock(null)).isFalse();
        assertThat(LoginPolicy.shouldLock(Collections.emptyList())).isFalse();
        assertThat(LoginPolicy.shouldLock(Arrays.asList(new Object(), new Object()))).isFalse();
        assertThat(LoginPolicy.shouldLock(Arrays.asList(new Object(), new Object(), new Object())))
                .isTrue();
    }

    @Test
    void failureWindowStart_subtractsOneHour() {
        OffsetDateTime now = OffsetDateTime.parse("2026-12-12T12:00:00Z");

        assertThat(LoginPolicy.failureWindowStart(now))
                .isEqualTo(OffsetDateTime.parse("2026-12-12T11:00:00Z"));
    }
}
