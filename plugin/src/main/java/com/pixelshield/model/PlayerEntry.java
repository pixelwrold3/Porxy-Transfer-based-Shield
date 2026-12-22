package com.pixelshield.model;

public class PlayerEntry {
    public final String uuid;
    public final String username;
    public final String ip;
    public volatile String source; // mainproxy | backendproxy
    public volatile String state;  // ACTIVE | GRACE
    public volatile long linkedAt;
    public volatile long lastSeen;
    public volatile long graceUntil;
    public volatile boolean usedOnBackend = false;

    public PlayerEntry(String uuid, String username, String ip, String source) {
        this.uuid = uuid.toLowerCase();
        this.username = username;
        this.ip = ip;
        this.source = source;
        this.state = "ACTIVE";
        long now = System.currentTimeMillis();
        this.linkedAt = now;
        this.lastSeen = now;
        this.graceUntil = 0L;
    }

    public boolean isInGrace(long now) {
        return "GRACE".equals(state) && now < graceUntil;
    }
}
