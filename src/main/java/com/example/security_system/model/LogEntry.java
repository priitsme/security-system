package com.example.security_system.model;

public class LogEntry {
    public String ip;
    public String endpoint;
    public String username;
    public String password;
    public String userAgent;

    public LogEntry(String ip, String endpoint, String username, String password, String userAgent) {
        this.ip = ip;
        this.endpoint = endpoint;
        this.username = username;
        this.password = password;
        this.userAgent = userAgent;
    }
}