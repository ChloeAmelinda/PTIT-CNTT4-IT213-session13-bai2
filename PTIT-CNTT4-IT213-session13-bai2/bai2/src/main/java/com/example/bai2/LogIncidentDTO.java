package com.example.bai2;

import java.time.LocalDateTime;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A structured, PII-safe representation of one logistics error log. */
public record LogIncidentDTO(
        LocalDateTime timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage) {

    private static final Pattern TRACKING_CODE = Pattern.compile("RK-\\d{4}-\\d{3}");
    private static final Pattern CUSTOMER = Pattern.compile("^\\s*(.+?)\\s*\\(\\s*(\\d{10})\\s*\\)\\s*$");

    public LogIncidentDTO {
        if (timestamp == null || serviceName == null || serviceName.isBlank()
                || hubCode == null || hubCode.isBlank() || errorMessage == null || errorMessage.isBlank()) {
            throw new IllegalArgumentException("Required incident fields are missing");
        }
        if (trackingCode == null || !TRACKING_CODE.matcher(trackingCode).matches()) {
            throw new IllegalArgumentException("Invalid tracking code: " + trackingCode);
        }
        maskedCustomer = maskCustomer(maskedCustomer);
    }

    /** Converts "Nguyen Van An (0912345678)" to "N*** A*** (091****678)". */
    public static String maskCustomer(String rawCustomer) {
        if (rawCustomer == null) {
            throw new IllegalArgumentException("Customer must not be null");
        }
        Matcher matcher = CUSTOMER.matcher(rawCustomer);
        if (!matcher.matches()) {
            throw new IllegalArgumentException("Customer must have format: Full name (10-digit phone)");
        }

        String[] nameParts = matcher.group(1).trim().split("\\s+");
        String maskedName = nameParts.length == 1
                ? initial(nameParts[0])
                : initial(nameParts[0]) + " " + initial(nameParts[nameParts.length - 1]);
        String phone = matcher.group(2);
        return maskedName + " (" + phone.substring(0, 3) + "****" + phone.substring(7) + ")";
    }

    private static String initial(String namePart) {
        return namePart.charAt(0) + "***";
    }
}
