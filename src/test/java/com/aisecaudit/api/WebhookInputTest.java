package com.aisecaudit.api;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebhookInputTest {

    @Test
    void acceptsNormalRepoNames() {
        assertTrue(WebhookInput.isValidRepoFullName("michalradzik/ai-security-auditor"));
        assertTrue(WebhookInput.isValidRepoFullName("my-org/repo.name_2"));
    }

    @Test
    void rejectsPathTricksAndBadRepoNames() {
        assertFalse(WebhookInput.isValidRepoFullName(null));
        assertFalse(WebhookInput.isValidRepoFullName("repo-without-owner"));
        assertFalse(WebhookInput.isValidRepoFullName("owner/../../users"));
        assertFalse(WebhookInput.isValidRepoFullName("owner/.."));
        assertFalse(WebhookInput.isValidRepoFullName("owner/repo?per_page=100"));
        assertFalse(WebhookInput.isValidRepoFullName("owner/repo/extra"));
    }

    @Test
    void checksCommitShas() {
        assertTrue(WebhookInput.isValidSha("abc1234"));
        assertTrue(WebhookInput.isValidSha("0123456789abcdef0123456789abcdef01234567"));
        assertFalse(WebhookInput.isValidSha("abc"));
        assertFalse(WebhookInput.isValidSha("main"));
        assertFalse(WebhookInput.isValidSha("abc1234/../x"));
        assertFalse(WebhookInput.isValidSha(null));
    }

    @Test
    void checksPrNumbers() {
        assertTrue(WebhookInput.isValidPrNumber(1));
        assertFalse(WebhookInput.isValidPrNumber(0));
        assertFalse(WebhookInput.isValidPrNumber(-5));
        assertFalse(WebhookInput.isValidPrNumber(null));
    }
}
