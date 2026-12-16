package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIsExpired(t *testing.T) {
	expiry := time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC)

	require.False(t, isExpired(expiry, time.Date(2026, time.March, 9, 12, 0, 0, 0, time.UTC)), "day before")
	require.False(t, isExpired(expiry, time.Date(2026, time.March, 10, 23, 59, 59, 0, time.UTC)), "valid through the expiry date")
	require.True(t, isExpired(expiry, time.Date(2026, time.March, 11, 0, 0, 0, 0, time.UTC)), "day after")
	require.True(t, isExpired(time.Time{}, time.Now()), "an unknown expiry counts as expired")
}

func TestCredentialValidUntil(t *testing.T) {
	now := time.Date(2026, time.March, 10, 12, 0, 0, 0, time.UTC)

	validUntil, err := credentialValidUntil(time.Date(2035, time.January, 1, 0, 0, 0, 0, time.UTC), now)
	require.NoError(t, err)
	require.Equal(t, now.AddDate(1, 0, 0), validUntil, "capped at a year")

	validUntil, err = credentialValidUntil(time.Date(2026, time.May, 1, 0, 0, 0, 0, time.UTC), now)
	require.NoError(t, err)
	require.Equal(t, time.Date(2026, time.May, 2, 0, 0, 0, 0, time.UTC), validUntil,
		"ends when the document stops being valid")

	validUntil, err = credentialValidUntil(now, now)
	require.NoError(t, err, "valid through the expiry date")
	require.Equal(t, time.Date(2026, time.March, 11, 0, 0, 0, 0, time.UTC), validUntil)

	_, err = credentialValidUntil(time.Date(2026, time.March, 9, 0, 0, 0, 0, time.UTC), now)
	require.Error(t, err, "expired")

	_, err = credentialValidUntil(time.Time{}, now)
	require.Error(t, err, "an unknown expiry counts as expired")
}
