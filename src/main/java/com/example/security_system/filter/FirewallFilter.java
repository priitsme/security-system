package com.example.security_system.filter;

import com.example.security_system.service.RateLimiter;
import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class FirewallFilter implements Filter {

    private final Set<String> blockedIPs = ConcurrentHashMap.newKeySet();
    private final RateLimiter rateLimiter = new RateLimiter();

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest request = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;

        String ip = request.getRemoteAddr();

        // 1. Blocklist
        if (blockedIPs.contains(ip)) {
            response.sendError(403);
            return;
        }

        // 2. Rate limiting
        if (rateLimiter.isRateLimited(ip)) {
            forwardToHoneypot(request, response);
            return;
        }

        // 3. Basic suspicious check
        String query = request.getQueryString();
        if (query != null && query.toLowerCase().contains("drop")) {
            forwardToHoneypot(request, response);
            return;
        }

        chain.doFilter(req, res);
    }

    private void forwardToHoneypot(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        request.getRequestDispatcher("/honeypot").forward(request, response);
    }
}