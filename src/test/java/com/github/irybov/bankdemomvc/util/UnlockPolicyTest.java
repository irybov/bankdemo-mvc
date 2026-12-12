package com.github.irybov.bankdemomvc.util;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.OffsetDateTime;
import java.util.Collections;

import org.junit.jupiter.api.Test;

class UnlockPolicyTest {

    @Test
    void unlockThreshold_subtractsOneMinute() {
        OffsetDateTime now = OffsetDateTime.parse("2026-12-12T12:00:00Z");

        assertThat(UnlockPolicy.unlockThreshold(now))
                .isEqualTo(OffsetDateTime.parse("2026-12-12T11:59:00Z"));
    }

    @Test
    void hasAccountsToUnlock_handlesNullEmptyAndNonEmpty() {
        assertThat(UnlockPolicy.hasAccountsToUnlock(null)).isFalse();
        assertThat(UnlockPolicy.hasAccountsToUnlock(Collections.emptyList())).isFalse();
        assertThat(UnlockPolicy.hasAccountsToUnlock(Collections.singletonList(new Object())))
                .isTrue();
    }
}
