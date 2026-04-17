package com.example.security_system.controller;

import com.example.security_system.model.LogEntry;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.web.bind.annotation.*;

import java.io.FileWriter;
import java.util.ArrayList;
import java.util.List;

@RestController
public class HoneypotController {

    private List<LogEntry> logs = new ArrayList<>();

    // LOGIN CAPTURE
    @PostMapping("/login")
    public String handleLogin(
            @RequestParam String username,
            @RequestParam String password,
            HttpServletRequest request) {

        String ip = request.getRemoteAddr();
        String agent = request.getHeader("User-Agent");

        LogEntry log = new LogEntry(ip, "/login", username, password, agent);
        logs.add(log);
        saveToFile(log);

        // delay for realism
        try { Thread.sleep(1500); } catch (Exception ignored) {}

        return "<h3>Incorrect credentials. Please try again.</h3>";
    }

    // ADMIN PAGE ACCESS LOG
    @GetMapping("/admin-log")
    public void adminLog(HttpServletRequest request) {

        String ip = request.getRemoteAddr();
        String agent = request.getHeader("User-Agent");

        LogEntry log = new LogEntry(ip, "/admin", "-", "-", agent);
        logs.add(log);
        saveToFile(log);
    }

    // REAL ADMIN LOGIN
    @PostMapping("/real-admin-login")
    public String realAdminLogin(
            @RequestParam String username,
            @RequestParam String password,
            HttpSession session) {

        if (username.equals("realadmin") && password.equals("secret123")) {
            session.setAttribute("admin", true);
            return "<h3>Login successful</h3><a href='/logs'>Go to Logs</a>";
        }

        return "<h3>Invalid admin credentials</h3>";
    }

    // PROTECTED LOGS API
    @GetMapping("/logs")
    public Object getLogs(HttpSession session) {

        Boolean isAdmin = (Boolean) session.getAttribute("admin");

        if (isAdmin == null || !isAdmin) {
            return "Access Denied";
        }

        return logs;
    }

    // SAVE TO FILE
    private void saveToFile(LogEntry log) {
        try {
            FileWriter fw = new FileWriter("logs.txt", true);
            fw.write(log.ip + "," + log.endpoint + "," + log.username + "," + log.password + "," + log.userAgent + "\n");
            fw.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}