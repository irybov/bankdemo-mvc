package com.github.irybov.bankdemomvc.util;

import java.time.OffsetDateTime;
import java.util.Collection;

public final class UnlockPolicy {

    public static final long COOLDOWN_MINUTES = 1L;

    private UnlockPolicy() {
    }

    public static OffsetDateTime unlockThreshold(OffsetDateTime now) {
        return now.minusMinutes(COOLDOWN_MINUTES);
    }

    public static boolean hasAccountsToUnlock(Collection<?> locked) {
        return locked != null && !locked.isEmpty();
    }
}
