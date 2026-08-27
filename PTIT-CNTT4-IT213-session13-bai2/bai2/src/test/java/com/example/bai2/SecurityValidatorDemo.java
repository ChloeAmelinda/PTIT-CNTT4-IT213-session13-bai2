package com.example.bai2;

import java.nio.file.Path;
import java.time.LocalDateTime;

/** Runnable verification for the four mandatory cases, without external test libraries. */
public final class SecurityValidatorDemo {
    private SecurityValidatorDemo() {
    }

    public static void main(String[] args) {
        testSafeSql();
        testMaliciousSql();
        testPathTraversal();
        testPiiMasking();
        System.out.println("All 4 mandatory test cases passed.");
    }

    private static void testSafeSql() {
        String actual = LogisticsSecurityValidator.validateSql(
                "SELECT * FROM deliveries WHERE hub_code = 'HN-01'");
        assertEquals("SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100", actual);
        System.out.println("TC1 PASS: " + actual);
    }

    private static void testMaliciousSql() {
        assertSecurityException(() -> LogisticsSecurityValidator.validateSql(
                "SELECT * FROM deliveries; DROP TABLE deliveries;"));
        System.out.println("TC2 PASS: SecurityException thrown for malicious SQL");
    }

    private static void testPathTraversal() {
        assertSecurityException(() -> LogisticsSecurityValidator.sanitizeReportPath(
                "D:/bai2/reports", "../../Windows/System32/config.sys"));
        System.out.println("TC3 PASS: SecurityException thrown for path traversal");
    }

    private static void testPiiMasking() {
        LogIncidentDTO incident = new LogIncidentDTO(
                LocalDateTime.of(2026, 8, 21, 8, 30, 15), "sorting-hub-hn", "HN-01",
                "RK-2026-001", "Nguyen Van An (0912345678)", "Delivery delayed!");
        assertEquals("N*** A*** (091****678)", incident.maskedCustomer());
        System.out.println("TC4 PASS: " + incident.maskedCustomer());
    }

    private static void assertSecurityException(Runnable action) {
        try {
            action.run();
            throw new AssertionError("Expected SecurityException");
        } catch (SecurityException expected) {
            // Expected result.
        }
    }

    private static void assertEquals(String expected, String actual) {
        if (!expected.equals(actual)) {
            throw new AssertionError("Expected: " + expected + ", actual: " + actual);
        }
    }
}
