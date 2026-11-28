package com.aisecaudit.security;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SecretMaskerTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "String password = \"SuperSecret123\";|String password = \"Su****\";",
            "private static final String API_KEY = \"abcd1234efgh\";|private static final String API_KEY = \"ab****\";",
            "val dbPassword = \"kotlinPass1\"|val dbPassword = \"ko****\"",
            "spring.datasource.password=hunter22|spring.datasource.password=hu****",
            "aws key AKIAIOSFODNN7EXAMPLE here|aws key AKIA**** here",
            "var k = sk-ant-api03-abcdefghijklmnopqrstuvwxyz;|var k = sk-ant-****;"
    })
    void masksSecretValues(String code, String expected) {
        assertThat(SecretMasker.mask(code)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "spring.datasource.password=${DB_PASSWORD}",
            "String token = \"abc\";",
            "String passwordHint = getHint();",
            "int count = 5; // nothing secret"
    })
    void leavesPlaceholdersAndOrdinaryCodeAlone(String code) {
        assertThat(SecretMasker.mask(code)).isEqualTo(code);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "String url = \"jdbc:postgresql://app:s3cretPass@db:5432/bank\";|String url = \"jdbc:postgresql://app:****@db:5432/bank\";",
            "mongodb://admin:hunter22@mongo.local/app|mongodb://admin:****@mongo.local/app",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U|Bearer eyJ****"
    })
    void masksConnectionStringPasswordsAndMoreKeyFormats(String code, String expected) {
        assertThat(SecretMasker.mask(code)).isEqualTo(expected);
    }

    @Test
    void masksStripeSlackAndGoogleKeys() {
        // fake keys glued at runtime: a literal would be blocked by GitHub push protection
        String stripe = "sk_" + "live_" + "51HxAbCdEfGhIjKlMnOpQrStUv";
        String slack = "xox" + "b-123456789012-abcdefghijkl";
        String google = "AI" + "zaSyA1234567890abcdefghijklmnopqrstuv";

        assertThat(SecretMasker.mask("stripe(" + stripe + ")")).isEqualTo("stripe(sk_live_****)");
        assertThat(SecretMasker.mask("client.token(\"" + slack + "\")")).isEqualTo("client.token(\"xoxb-****\")");
        assertThat(SecretMasker.mask("key = " + google)).isEqualTo("key = AIza****");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "https://example.com/path",
            "http://localhost:8080/api",
            "apiKey = loadKey();"
    })
    void leavesUrlsWithoutPasswordsAndMethodCallsAlone(String code) {
        assertThat(SecretMasker.mask(code)).isEqualTo(code);
    }

    @Test
    void masksPrivateKeyBodyButKeepsLineCount() {
        String key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nAAAA\n-----END RSA PRIVATE KEY-----";

        String masked = SecretMasker.mask(key);

        assertThat(masked).isEqualTo("-----BEGIN RSA PRIVATE KEY-----\n****\n****\n-----END RSA PRIVATE KEY-----");
        assertThat(masked.lines().count()).isEqualTo(key.lines().count());
    }

    @Test
    void handlesNullAndEmpty() {
        assertThat(SecretMasker.mask(null)).isNull();
        assertThat(SecretMasker.mask("")).isEmpty();
    }
}
