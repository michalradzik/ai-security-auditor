package com.aisecaudit.api;

import java.util.regex.Pattern;

/**
 * Format checks for webhook fields that end up in GitHub API URLs.
 * Rejects values such as {@code owner/../../users} before they reach {@code GitHubService}.
 */
final class WebhookInput {

    // GitHub: owner = letters, digits, hyphens; repo = letters, digits, '.', '_', '-'
    private static final Pattern REPO_FULL_NAME =
            Pattern.compile("[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}");
    // Commit SHA: short (7) to full (40) hex
    private static final Pattern COMMIT_SHA = Pattern.compile("[0-9a-fA-F]{7,40}");

    private WebhookInput() {
    }

    /** True for "owner/repo"; false for path tricks like "." or ".." as the repo name. */
    static boolean isValidRepoFullName(String value) {
        if (value == null || !REPO_FULL_NAME.matcher(value).matches()) {
            return false;
        }
        String repo = value.substring(value.indexOf('/') + 1);
        return !repo.equals(".") && !repo.equals("..");
    }

    /** True for a 7-40 character hex commit SHA. */
    static boolean isValidSha(String value) {
        return value != null && COMMIT_SHA.matcher(value).matches();
    }

    /** True for a positive pull request number. */
    static boolean isValidPrNumber(Integer value) {
        return value != null && value >= 0;
    }
}
