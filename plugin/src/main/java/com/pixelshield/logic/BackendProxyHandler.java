package com.pixelshield.logic;

import com.google.gson.JsonObject;
import com.pixelshield.ProxyShieldPlugin;
import com.pixelshield.config.ConfigManager;
import com.pixelshield.model.PlayerEntry;
import com.pixelshield.net.PanelClient;
import com.velocitypowered.api.event.PostOrder;
import com.velocitypowered.api.event.ResultedEvent;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.player.CookieReceiveEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;

import java.nio.charset.StandardCharsets;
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

    private static class TokenEntry {
        final String uuid;
        final String username;
        final String ip;
        final long expiresAt;

        TokenEntry(String uuid, String username, String ip, long expiresAt) {
            this.uuid = uuid.toLowerCase();
            this.username = username;
            this.ip = ip;
            this.expiresAt = expiresAt;
        }
    }

    // Whitelisted entries synced from mainproxy (keyed by lowercase UUID)
    private final Map<String, PlayerEntry> whitelist = new ConcurrentHashMap<>();
    // Currently connected players on THIS backendproxy (lowercase UUID -> ip)
    private final Map<String, String> onlineHere = new ConcurrentHashMap<>();
    // Single-use cryptographic transfer tokens (token -> TokenEntry)
    private final Map<String, TokenEntry> pendingTokens = new ConcurrentHashMap<>();
    // Players with an active fresh transfer window from mainproxy /practice (lowercase uuid -> expiresAt ms)
    private final Map<String, Long> pendingTransfers = new ConcurrentHashMap<>();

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
        String token = getStr(body, "token");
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

        if (token != null && !token.isBlank()) {
            long ttlMs = Math.max(15, config.graceSeconds + 7) * 1000L;
            pendingTokens.put(token, new TokenEntry(key, username != null ? username : "", ip, System.currentTimeMillis() + ttlMs));
        }

        boolean isTransfer = body != null && body.has("transfer") && body.get("transfer").getAsBoolean();
        if (isTransfer) {
            long ttlMs = Math.max(15, config.graceSeconds + 7) * 1000L;
            pendingTransfers.put(key, System.currentTimeMillis() + ttlMs);
        }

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

    @Subscribe(order = PostOrder.LAST)
    public void onLogin(LoginEvent event) {
        Player player = event.getPlayer();
        String ip = MainProxyHandler.extractIp(player);
        String username = player.getUsername();
        String uuid = player.getUniqueId().toString().toLowerCase();

        if (!config.hasConfiguredSecret()) return;

        // Layer 1: Strict IP + (username/uuid) check.
        // Cross-IP username-only matching is ONLY permitted when the socket IP is a private Docker/NAT bridge IP.
        PlayerEntry matched = findAllowedEntry(ip, username, uuid);

        // Layer 2: Fallback check on local Web Panel (<1ms on 127.0.0.1) with the exact same strict IP rule.
        if (matched == null && ip != null) {
            JsonObject panelRes = panel.verifyPlayer(ip, username, uuid);
            if (panelRes != null && panelRes.has("allowed") && panelRes.get("allowed").getAsBoolean()) {
                JsonObject e = panelRes.has("entry") && panelRes.get("entry").isJsonObject()
                        ? panelRes.getAsJsonObject("entry") : null;
                String eUuid = (e != null && e.has("uuid")) ? e.get("uuid").getAsString() : uuid;
                String eUser = (e != null && e.has("username")) ? e.get("username").getAsString() : username;
                matched = new PlayerEntry(eUuid, eUser, ip, "mainproxy");
                whitelist.put(matched.uuid, matched);
            }
        }

        if (matched == null) {
            if (config.verifyFailClosed) {
                event.setResult(ResultedEvent.ComponentResult.denied(
                        ProxyShieldPlugin.brandedKick("nice try lol now go and join with main proxy")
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

        // Block duplicate login if the player is still actively online on mainproxy
        // AND did NOT trigger a fresh /practice (transfers_command.yml) transfer.
        long nowMs = System.currentTimeMillis();
        Long transferExp = pendingTransfers.remove(matched.uuid);
        boolean hasFreshTransfer = transferExp != null && nowMs < transferExp;
        if (!hasFreshTransfer) {
            // 1) Check Web Panel live presence (also checks transferPending from /v1/plugin/transfer-token!)
            JsonObject mainOnline = panel.checkOnlineInPanel("mainproxy", username, uuid);
            boolean panelSaysTransfer = mainOnline != null && mainOnline.has("transferPending") && mainOnline.get("transferPending").getAsBoolean();
            boolean panelSaysOnline = mainOnline != null && mainOnline.has("online") && mainOnline.get("online").getAsBoolean();
            if (!panelSaysTransfer && panelSaysOnline) {
                denyDuplicateBackend(event, username, uuid, ip, "mainproxy");
                return;
            }
            // 2) Fallback: if Web Panel was unreachable, check direct mainproxy peer port(s)
            if (mainOnline == null) {
                for (PanelClient.PeerInfo mainPeer : panel.getPeersByType("mainproxy")) {
                    Boolean onMain = panel.callPeerHasPlayer(mainPeer, uuid, username, true);
                    if (Boolean.TRUE.equals(onMain)) {
                        denyDuplicateBackend(event, username, uuid, ip, mainPeer.name);
                        return;
                    }
                }
            }
        }

        // Clean up any stale ghost session on THIS backendproxy for a legitimately verified player
        // so Velocity does not kick them with "You are already connected to this proxy!"
        server.getPlayer(username).ifPresent(ghost -> {
            if (ghost != player) {
                logger.info("[Shield] Clearing stale ghost session for {} on backendproxy", username);
                ghost.disconnect(Component.text("Your session was transferred from the main proxy.", NamedTextColor.YELLOW));
            }
        });

        // Notify Web Panel immediately (sync on local 127.0.0.1!) so mainproxy blocks duplicate join instantly
        panel.pushPresence("join", uuid, username);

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

    private void denyDuplicateBackend(LoginEvent event, String username, String uuid, String ip, String mainName) {
        event.setResult(ResultedEvent.ComponentResult.denied(
                ProxyShieldPlugin.brandedKick("You are already online!")
        ));
        logger.warn("[Shield] BLOCKED duplicate backendproxy join: {} ({}) is still online on {}", username, uuid, mainName);
        async.submit(() -> panel.pushLog(
                "WARN",
                "CROSS_PROXY_DENY",
                "Blocked backendproxy join: USER=" + username + " UID=" + uuid + " IP=" + ip + " (already online on " + mainName + ")"
        ));
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onPostLogin(PostLoginEvent event) {
        if (!config.hasConfiguredSecret()) return;
        Player player = event.getPlayer();
        String uuid = player.getUniqueId().toString().toLowerCase();
        String username = player.getUsername();
        String ip = MainProxyHandler.extractIp(player);
        // Only register live presence once Velocity fully admits the player
        onlineHere.put(uuid, ip != null ? ip : "");
        async.submit(() -> panel.pushPresence("join", uuid, username));
    }

    @Subscribe
    public void onCookieReceive(CookieReceiveEvent event) {
        if (!MainProxyHandler.TRANSFER_COOKIE_KEY.equals(event.getOriginalKey())) {
            return;
        }
        // Never leak the shield token cookie to backend Paper/Spigot servers
        event.setResult(CookieReceiveEvent.ForwardResult.handled());

        Player player = event.getPlayer();
        String ip = MainProxyHandler.extractIp(player);
        String username = player.getUsername();
        String uuid = player.getUniqueId().toString().toLowerCase();
        byte[] raw = event.getOriginalData();

        if (raw == null || raw.length == 0) {
            // Player arrived without the one-time transfer cookie (e.g. same-IP OP spoof or direct Reconnect)
            if (config.verifyFailClosed) {
                player.disconnect(ProxyShieldPlugin.brandedKick("nice try lol now go and join with main proxy"));
                logger.warn("[Shield] COOKIE_MISSING: user={} uuid={} ip={}", username, uuid, ip);
                async.submit(() -> panel.pushLog(
                        "ERROR",
                        "COOKIE_DENY",
                        "Blocked missing transfer cookie: USER=" + username + " UID=" + uuid + " IP=" + ip
                ));
            }
            return;
        }

        String token = new String(raw, StandardCharsets.UTF_8).trim();
        long now = System.currentTimeMillis();
        boolean valid = false;

        // Check local single-use token map first
        TokenEntry local = pendingTokens.remove(token);
        if (local != null && now < local.expiresAt) {
            boolean userMatch = username.equalsIgnoreCase(local.username) || uuid.equalsIgnoreCase(local.uuid);
            boolean ipMatch = isPrivateOrLoopbackIp(ip) || (ip != null && ip.equals(local.ip));
            if (userMatch && ipMatch) {
                valid = true;
            }
        }

        // Fallback: validate + consume single-use token against local Web Panel
        if (!valid && ip != null) {
            JsonObject panelRes = panel.verifyPlayer(ip, username, uuid, token);
            if (panelRes != null && panelRes.has("allowed") && panelRes.get("allowed").getAsBoolean()) {
                valid = true;
            }
        }

        if (!valid && config.verifyFailClosed) {
            player.disconnect(ProxyShieldPlugin.brandedKick("nice try lol now go and join with main proxy"));
            logger.warn("[Shield] COOKIE_INVALID: user={} uuid={} ip={}", username, uuid, ip);
            async.submit(() -> panel.pushLog(
                    "ERROR",
                    "COOKIE_DENY",
                    "Blocked invalid/expired transfer cookie: USER=" + username + " UID=" + uuid + " IP=" + ip
            ));
        }
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        Player player = event.getPlayer();
        String uuid = player.getUniqueId().toString().toLowerCase();
        String ip = MainProxyHandler.extractIp(player);
        onlineHere.remove(uuid);
        // Only clear live presence if this player isn't still connected on this proxy
        if (server.getPlayer(player.getUniqueId()).isEmpty() && server.getPlayer(player.getUsername()).isEmpty()) {
            async.submit(() -> panel.pushPresence("leave", uuid, player.getUsername()));
        }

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
        // Clean up expired single-use transfer tokens & transfer windows
        pendingTokens.entrySet().removeIf(e -> now >= e.getValue().expiresAt);
        pendingTransfers.entrySet().removeIf(e -> now >= e.getValue());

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
        if (ip == null) return null;
        boolean privateIp = isPrivateOrLoopbackIp(ip);
        for (PlayerEntry entry : whitelist.values()) {
            boolean userMatch = username != null && !username.isBlank() && username.equalsIgnoreCase(entry.username);
            boolean uuidMatch = uuid != null && !uuid.isBlank() && uuid.equalsIgnoreCase(entry.uuid);
            if (!(userMatch || uuidMatch)) continue;

            // Strict: public IPs MUST match exactly (blocks cross-IP alt->Owner spoofing).
            // Only private Docker/NAT bridge IPs skip exact IP equality.
            if (ip.equals(entry.ip) || privateIp) {
                return entry;
            }
        }
        return null;
    }

    public static boolean isPrivateOrLoopbackIp(String ip) {
        if (ip == null) return false;
        if (ip.equals("127.0.0.1") || ip.equals("::1")) return true;
        if (ip.startsWith("10.") || ip.startsWith("192.168.")) return true;
        if (ip.startsWith("172.")) {
            String[] parts = ip.split("\\.");
            if (parts.length >= 2) {
                try {
                    int second = Integer.parseInt(parts[1]);
                    return second >= 16 && second <= 31;
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return false;
    }

    private String getStr(JsonObject obj, String key) {
        return obj != null && obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : null;
    }

    public void shutdown() {
        async.shutdownNow();
    }
}
