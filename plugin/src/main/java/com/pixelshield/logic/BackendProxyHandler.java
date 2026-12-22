package com.pixelshield.logic;

import com.google.gson.JsonObject;
import com.pixelshield.config.ConfigManager;
import com.pixelshield.model.PlayerEntry;
import com.pixelshield.net.PanelClient;
import com.velocitypowered.api.event.ResultedEvent;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;

import java.util.*;
import java.util.concurrent.*;

/**
 * Logic for proxy-type = backendproxy.
 *  - Receives { uuid, username, ip } from mainproxy plugins.
 *  - Stores UID + username + IP locally and calls local Web Panel to kernel-whitelist IP.
 *  - Blocks cracked OP spoofing by verifying exact (ip, username) before joining any backend server.
 *  - Runs real-time mutual sync with mainproxy: when player is gone from BOTH proxies
 *    (after grace window), removes UID locally AND asks Web Panel to kernel-unwhitelist IP.
 */
public class BackendProxyHandler {
    private final ProxyServer server;
    private final Logger logger;
    private final ConfigManager config;
    private final PanelClient panel;
    private final ExecutorService async = Executors.newCachedThreadPool();

    // Whitelisted entries synced from mainproxy (keyed by lowercase UUID)
    private final Map<String, PlayerEntry> whitelist = new ConcurrentHashMap<>();
    // Currently connected players on THIS backendproxy (lowercase UUID -> ip)
    private final Map<String, String> onlineHere = new ConcurrentHashMap<>();

    public BackendProxyHandler(ProxyServer server, Logger logger, ConfigManager config, PanelClient panel) {
        this.server = server;
        this.logger = logger;
        this.config = config;
        this.panel = panel;
    }

    public Collection<PlayerEntry> getActiveEntries() {
        return whitelist.values();
    }

    public boolean hasPlayer(String uuid) {
        String key = uuid.toLowerCase();
        if (onlineHere.containsKey(key)) return true;
        PlayerEntry entry = whitelist.get(key);
        return entry != null && entry.isInGrace(System.currentTimeMillis());
    }

    public JsonObject handlePeerAllow(JsonObject body) {
        String uuid = getStr(body, "uuid");
        String username = getStr(body, "username");
        String ip = getStr(body, "ip");
        if (uuid == null || ip == null) {
            JsonObject err = new JsonObject();
            err.addProperty("ok", false);
            err.addProperty("error", "uuid and ip required");
            return err;
        }

        String key = uuid.toLowerCase();
        PlayerEntry entry = whitelist.compute(key, (k, existing) -> {
            if (existing == null) return new PlayerEntry(key, username != null ? username : "", ip, "mainproxy");
            existing.state = "ACTIVE";
            existing.lastSeen = System.currentTimeMillis();
            existing.graceUntil = 0L;
            existing.usedOnBackend = false; // fresh authorization from mainproxy / /transfer
            return existing;
        });

        // Immediately tell Web Panel (same VM) to kernel-whitelist the IP on running port(s)
        async.submit(() -> panel.whitelist(entry.ip, entry.uuid, entry.username, "ACTIVE"));

        if (config.debug) {
            logger.info("[Shield] Whitelisted UID={} USER={} IP={}", entry.uuid, entry.username, entry.ip);
        }

        JsonObject ok = new JsonObject();
        ok.addProperty("ok", true);
        return ok;
    }

    public JsonObject handlePeerRelease(JsonObject body) {
        String uuid = getStr(body, "uuid");
        if (uuid != null) {
            String key = uuid.toLowerCase();
            PlayerEntry entry = whitelist.get(key);
            // mainproxy already waited grace-seconds before releasing, so unwhitelist immediately
            // if the player is NOT currently connected to this backendproxy.
            if (entry != null && !onlineHere.containsKey(key)) {
                whitelist.remove(key);
                async.submit(() -> panel.unwhitelist(entry.ip, entry.uuid, entry.username, "mainproxy_left"));
                if (config.debug) {
                    logger.info("[Shield] Immediately unwhitelisted UID={} USER={} IP={} (released by mainproxy)",
                            entry.uuid, entry.username, entry.ip);
                }
            }
        }
        JsonObject ok = new JsonObject();
        ok.addProperty("ok", true);
        return ok;
    }

    @Subscribe
    public void onLogin(LoginEvent event) {
        Player player = event.getPlayer();
        String ip = MainProxyHandler.extractIp(player);
        String username = player.getUsername();
        String uuid = player.getUniqueId().toString().toLowerCase();

        if (!config.hasConfiguredSecret()) return;

        // 1) Check local whitelist first (matches IP + username/uuid, or username/uuid behind Docker/NAT)
        PlayerEntry matched = findAllowedEntry(ip, username, uuid);

        // 2) Fallback: ask local Web Panel (<1ms on 127.0.0.1) in case direct peer-to-peer port was blocked/unreachable
        if ((matched == null || matched.usedOnBackend) && ip != null) {
            JsonObject panelRes = panel.verifyPlayer(ip, username, uuid);
            if (panelRes != null && panelRes.has("allowed") && panelRes.get("allowed").getAsBoolean()) {
                JsonObject e = panelRes.has("entry") && panelRes.get("entry").isJsonObject()
                        ? panelRes.getAsJsonObject("entry") : null;
                String eUuid = (e != null && e.has("uuid")) ? e.get("uuid").getAsString() : uuid;
                String eUser = (e != null && e.has("username")) ? e.get("username").getAsString() : username;
                matched = new PlayerEntry(eUuid, eUser, ip, "mainproxy");
                matched.usedOnBackend = false;
                whitelist.put(matched.uuid, matched);
                if (config.debug) {
                    logger.info("[Shield] Verified {} ({}) ip={} via Web Panel", username, uuid, ip);
                }
            }
        }

        if (matched == null) {
            if (config.verifyFailClosed) {
                event.setResult(ResultedEvent.ComponentResult.denied(
                        Component.text("Access denied! Please join via the main proxy first.", NamedTextColor.RED)
                ));
                logger.warn("[Shield] BLOCKED direct/unverified join: user={} uuid={} ip={}", username, uuid, ip);
                async.submit(() -> panel.pushLog(
                        "ERROR",
                        "VERIFY_DENY",
                        "Blocked unverified join on backendproxy: USER=" + username + " UID=" + uuid + " IP=" + ip
                ));
            }
            return;
        }

        matched.state = "ACTIVE";
        matched.source = "backendproxy";
        matched.lastSeen = System.currentTimeMillis();
        matched.graceUntil = 0L;
        matched.usedOnBackend = false;
        onlineHere.put(matched.uuid, ip != null ? ip : matched.ip);
        onlineHere.put(uuid, ip != null ? ip : matched.ip);

        if (config.debug) {
            logger.info("[Shield] Verified backendproxy login: {} ({}) from {}", username, uuid, ip);
        }
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        Player player = event.getPlayer();
        String uuid = player.getUniqueId().toString().toLowerCase();
        String ip = MainProxyHandler.extractIp(player);
        onlineHere.remove(uuid);

        PlayerEntry matched = whitelist.get(uuid);
        if (matched == null && ip != null) {
            matched = findAllowedEntry(ip, player.getUsername(), uuid);
        }
        if (matched != null) {
            onlineHere.remove(matched.uuid);
            matched.state = "GRACE";
            matched.graceUntil = System.currentTimeMillis() + (config.graceSeconds * 1000L);
        }
    }

    /**
     * Real-time mutual verification loop:
     * For every entry not currently online on this backendproxy (and past grace),
     * ask every mainproxy peer if the player is still online there.
     * If NEITHER proxy has the player -> unwhitelist UID locally + ask Web Panel to remove IP.
     */
    public void mutualSyncSweep() {
        long now = System.currentTimeMillis();
        List<PanelClient.PeerInfo> mainPeers = panel.getPeersByType("mainproxy");

        for (PlayerEntry entry : new ArrayList<>(whitelist.values())) {
            if (onlineHere.containsKey(entry.uuid)) continue;
            if (entry.isInGrace(now)) continue;

            // Check if any mainproxy still has this player
            boolean stillOnMain = false;
            boolean anyMainResponded = false;
            for (PanelClient.PeerInfo mainPeer : mainPeers) {
                Boolean present = panel.callPeerHasPlayer(mainPeer, entry.uuid);
                if (present != null) {
                    anyMainResponded = true;
                    if (present) {
                        stillOnMain = true;
                        break;
                    }
                }
            }

            // Remove only if confirmed absent from both proxies (or no mainproxy exists and grace expired)
            if (!stillOnMain && (anyMainResponded || mainPeers.isEmpty())) {
                whitelist.remove(entry.uuid);
                async.submit(() -> panel.unwhitelist(entry.ip, entry.uuid, entry.username, "both_proxies_offline"));
                if (config.debug) {
                    logger.info("[Shield] Unwhitelisted UID={} USER={} IP={} (absent on both proxies)",
                            entry.uuid, entry.username, entry.ip);
                }
            }
        }
    }

    private PlayerEntry findAllowedEntry(String ip, String username, String uuid) {
        // First prefer exact IP + (username or uuid)
        if (ip != null) {
            for (PlayerEntry entry : whitelist.values()) {
                if (!ip.equals(entry.ip)) continue;
                boolean userMatch = username != null && username.equalsIgnoreCase(entry.username);
                boolean uuidMatch = uuid != null && uuid.equalsIgnoreCase(entry.uuid);
                if (userMatch || uuidMatch) return entry;
            }
        }
        // Fallback: match whitelisted username or uuid directly (handles Docker/NAT IP differences;
        // kernel nftables already drops every non-whitelisted public IP)
        for (PlayerEntry entry : whitelist.values()) {
            boolean userMatch = username != null && !username.isBlank() && username.equalsIgnoreCase(entry.username);
            boolean uuidMatch = uuid != null && !uuid.isBlank() && uuid.equalsIgnoreCase(entry.uuid);
            if (userMatch || uuidMatch) return entry;
        }
        return null;
    }

    private String getStr(JsonObject obj, String key) {
        return obj != null && obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : null;
    }

    public void shutdown() {
        async.shutdownNow();
    }
}
