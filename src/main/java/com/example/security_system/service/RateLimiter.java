package com.example.security_system.service;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class RateLimiter {

    private final Map<String, Queue<Long>> requestMap = new ConcurrentHashMap<>();

    private static final long WINDOW = 10_000;
    private static final int LIMIT = 20;

    public boolean isRateLimited(String ip) {
        long now = System.currentTimeMillis();

        requestMap.putIfAbsent(ip, new LinkedList<>());
        Queue<Long> queue = requestMap.get(ip);

        while (!queue.isEmpty() && now - queue.peek() > WINDOW) {
            queue.poll();
        }

        queue.add(now);

        return queue.size() > LIMIT;
    }
}