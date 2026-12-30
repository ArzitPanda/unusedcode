/**
 * Sample Java service with dead code, commented code, and PII.
 */
package com.example;

public class UserService {

    // public static final String API_KEY = "sk_live_9f8e7d6c5b4a";
    // String hardcodedPan = "ABCDE1234F";

    public String greeting(String name) {
        return "Hello, " + name;
    }

    // Dead / unused private method
    private void unusedHelper() {
        System.out.println("this is never called");
    }

    // Commented-out dead block
    /*
    public String legacyLogin(String user) {
        return "legacy " + user;
    }
    */

    private String unusedAadhaar = "4520 1234 5678 9012";

    public String contactCard() {
        // return "4111111111111111";
        return "5555555555554444";
    }
}