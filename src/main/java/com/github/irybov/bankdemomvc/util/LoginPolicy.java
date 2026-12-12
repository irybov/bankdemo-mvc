package com.github.irybov.bankdemomvc.util;

import java.time.OffsetDateTime;
import java.util.Collection;

public final class LoginPolicy {

    public static final long FAILURE_WINDOW_HOURS = 1L;
    public static final int LOCK_AFTER_FAILURES = 3;

    private LoginPolicy() {}

    public static OffsetDateTime failureWindowStart(OffsetDateTime now) {
        return now.minusHours(FAILURE_WINDOW_HOURS);
    }

    public static boolean shouldLock(Collection<?> recentFailures) {
        return recentFailures != null && recentFailures.size() >= LOCK_AFTER_FAILURES;
    }
}
