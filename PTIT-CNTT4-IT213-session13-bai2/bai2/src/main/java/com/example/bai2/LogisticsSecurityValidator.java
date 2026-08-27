package com.example.bai2;

import java.nio.file.Path;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Security boundary for SQL submitted by an agent and report file paths. */
public final class LogisticsSecurityValidator {
    private static final Pattern DANGEROUS_SQL = Pattern.compile(
            "(?i)(\\b(?:DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE)\\b|--|;)");
    private static final Pattern LIMIT = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)\\b");

    private LogisticsSecurityValidator() {
    }

    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.isBlank()) {
            throw new SecurityException("SQL must not be blank");
        }

        String sql = rawSql.trim();
        if (!sql.toUpperCase(Locale.ROOT).matches("SELECT\\b[\\s\\S]*")) {
            throw new SecurityException("Only SELECT statements are allowed");
        }
        if (DANGEROUS_SQL.matcher(sql).find()) {
            throw new SecurityException("Dangerous SQL keyword or token detected");
        }

        Matcher limitMatcher = LIMIT.matcher(sql);
        if (!limitMatcher.find()) {
            return sql + " LIMIT 100";
        }

        int requestedLimit;
        try {
            requestedLimit = Integer.parseInt(limitMatcher.group(1));
        } catch (NumberFormatException ex) {
            throw new SecurityException("Invalid LIMIT value", ex);
        }
        if (requestedLimit > 100) {
            return limitMatcher.replaceFirst("LIMIT 100");
        }
        return sql;
    }

    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || userFileName == null || baseDir.isBlank() || userFileName.isBlank()) {
            throw new SecurityException("Report path must not be blank");
        }

        Path base = Path.of(baseDir).toAbsolutePath().normalize();
        Path supplied = Path.of(userFileName);
        if (supplied.isAbsolute()) {
            throw new SecurityException("Absolute report paths are not allowed");
        }

        Path safePath = base.resolve(supplied).normalize();
        if (!safePath.startsWith(base)) {
            throw new SecurityException("Path traversal detected");
        }
        return safePath;
    }
}
