package com.pixelshield.logic;

import com.google.gson.JsonObject;
import com.pixelshield.ProxyShieldPlugin;
import com.pixelshield.config.ConfigManager;
import com.pixelshield.model.PlayerEntry;
import com.pixelshield.net.PanelClient;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.PostOrder;
import com.velocitypowered.api.event.ResultedEvent;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.player.ServerConnectedEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;

/**
 * Logic for proxy-type = mainproxy.
 * Leaves JPremium completely untouched: only links players AFTER they join an
 * auth-passed server (e.g. "lobby"). Pushes { uuid, username, ip } to every
 * backendproxy plugin in the group so backendproxy can whitelist UID locally
 * and ask the Web Panel to kernel-whitelist IP.
 */
public class MainProxyHandler {
    public static final Key TRANSFER_COOKIE_KEY = Key.key("proxyshield", "transfer");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final ProxyServer server;
    private final Logger logger;
    private final ConfigManager config;
    private final PanelClient panel;
    private final ExecutorService async = Executors.newCachedThreadPool();

    private final Map<String, PlayerEntry> players = new ConcurrentHashMap<>();

    public MainProxyHandler(ProxyServer server, Logger logger, ConfigManager config, PanelClient panel) {
        this.server = server;
        this.logger = logger;
        this.config = config;
        this.panel = panel;
    }

    public Collection<PlayerEntry> getActiveEntries() {
        return players.values();
    }

    public boolean hasPlayer(String uuid) {
        PlayerEntry entry = players.get(uuid.toLowerCase());
        if (entry == null) return false;
        if ("ACTIVE".equals(entry.state)) return true;
        return entry.isInGrace(System.currentTimeMillis());
    }

    @Subscribe(order = PostOrder.LAST)
    public void onLogin(LoginEvent event) {
        if (!config.hasConfiguredSecret()) return;
        Player player = event.getPlayer();
        String uuid = player.getUniqueId().toString().toLowerCase();
        String username = player.getUsername();

        // Block joining mainproxy if the player is currently connected to any backendproxy.
        String onlineBackend = checkOnlineOnAnyBackend(uuid, username);
        if (onlineBackend != null) {
            denyAlreadyOnline(event, player, username, uuid, onlineBackend);
            return;
        }

        // Report live presence on mainproxy immediately (sync to avoid race with 2nd window!)
        panel.pushPresence("join", uuid, username);
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onPostLogin(PostLoginEvent event) {
        if (!config.hasConfiguredSecret()) return;
        Player player = event.getPlayer();
        String uuid = player.getUniqueId().toString().toLowerCase();
        String username = player.getUsername();

        // Safety net: in case another plugin (e.g. JPremium) overwrote LoginEvent.setResult(denied)
        String onlineBackend = checkOnlineOnAnyBackend(uuid, username);
        if (onlineBackend != null) {
            player.disconnect(ProxyShieldPlugin.brandedKick("You are already online!"));
            async.submit(() -> panel.pushPresence("leave", uuid, username));
            logger.warn("[Shield] BLOCKED mainproxy PostLogin: {} ({}) is already online on {}", username, uuid, onlineBackend);
            String ip = extractIp(player);
            async.submit(() -> panel.pushLog(
                    "WARN",
                    "CROSS_PROXY_DENY",
                    "Blocked mainproxy join (PostLogin): USER=" + username + " UID=" + uuid + " IP=" + ip + " (already online on " + onlineBackend + ")"
            ));
            return;
        }

        async.submit(() -> panel.pushPresence("join", uuid, username));
    }

    private String checkOnlineOnAnyBackend(String uuid, String username) {
        // 1) Check Web Panel live presence FIRST (single fast call; never blocked by peer firewall!).
        JsonObject panelOnline = panel.checkOnlineInPanel("backendproxy", username, uuid);
        if (panelOnline != null && panelOnline.has("online") && panelOnline.get("online").getAsBoolean()) {
            return panelOnline.has("proxyName") ? panelOnline.get("proxyName").getAsString() : "backendproxy";
        }
        // 2) Also check direct backendproxy peer port(s) if Web Panel returned null OR false
        //    (covers any momentary panel lag or missed presence push)
        for (PanelClient.PeerInfo peer : panel.getPeersByType("backendproxy")) {
            Boolean onlineOnBackend = panel.callPeerHasPlayer(peer, uuid, username, true);
            if (Boolean.TRUE.equals(onlineOnBackend)) {
                return peer.name;
            }
        }
        return null;
    }

    private void denyAlreadyOnline(LoginEvent event, Player player, String username, String uuid, String proxyName) {
        event.setResult(ResultedEvent.ComponentResult.denied(
                ProxyShieldPlugin.brandedKick("You are already online!")
        ));
        logger.warn("[Shield] BLOCKED mainproxy join: {} ({}) is already online on {}", username, uuid, proxyName);
        String ip = extractIp(player);
        async.submit(() -> panel.pushLog(
                "WARN",
                "CROSS_PROXY_DENY",
                "Blocked mainproxy join: USER=" + username + " UID=" + uuid + " IP=" + ip + " (already online on " + proxyName + ")"
        ));
    }

    @Subscribe
    public void onServerConnected(ServerConnectedEvent event) {
        Player player = event.getPlayer();
        String serverName = event.getServer().getServerInfo().getName();
        if (!config.isAuthPassedServer(serverName)) {
            return; // Wait until player leaves loginserver-1 / passes JPremium!
        }

        String uuid = player.getUniqueId().toString().toLowerCase();
        String username = player.getUsername();
        String ip = extractIp(player);
        if (ip == null) return;

        PlayerEntry entry = players.compute(uuid, (k, existing) -> {
            if (existing == null) return new PlayerEntry(uuid, username, ip, "mainproxy");
            existing.state = "ACTIVE";
            existing.lastSeen = System.currentTimeMillis();
            existing.graceUntil = 0L;
            return existing;
        });

        if (config.debug) {
            logger.info("[Shield] Linked authenticated player {} ({}) ip={} via {}", username, uuid, ip, serverName);
        }
        async.submit(() -> pushAllowToBackends(entry));
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        Player player = event.getPlayer();
        String uuid = player.getUniqueId().toString().toLowerCase();
        // Only clear presence if the player is no longer connected on this proxy
        if (server.getPlayer(player.getUniqueId()).isEmpty() && server.getPlayer(player.getUsername()).isEmpty()) {
            async.submit(() -> panel.pushPresence("leave", uuid, player.getUsername()));
        }
        PlayerEntry entry = players.get(uuid);
        if (entry == null) return;

        entry.state = "GRACE";
        entry.graceUntil = System.currentTimeMillis() + (config.graceSeconds * 1000L);
        if (config.debug) {
            logger.info("[Shield] {} disconnected from mainproxy, entering {}s grace window", entry.username, config.graceSeconds);
        }
    }

    public void sweepExpiredGrace() {
        long now = System.currentTimeMillis();
        List<PlayerEntry> expired = new ArrayList<>();
        for (PlayerEntry e : players.values()) {
            if ("GRACE".equals(e.state) && now >= e.graceUntil) {
                expired.add(e);
            }
        }
        for (PlayerEntry e : expired) {
            players.remove(e.uuid);
            async.submit(() -> pushReleaseToBackends(e));
        }
    }

    private void pushAllowToBackends(PlayerEntry entry, boolean isTransfer, String token) {
        JsonObject body = new JsonObject();
        body.addProperty("uuid", entry.uuid);
        body.addProperty("username", entry.username);
        body.addProperty("ip", entry.ip);
        body.addProperty("source", "mainproxy");
        body.addProperty("transfer", isTransfer);
        if (token != null && !token.isBlank()) {
            body.addProperty("token", token);
        }

        List<PanelClient.PeerInfo> backends = panel.getPeersByType("backendproxy");
        boolean sentAny = false;
        for (PanelClient.PeerInfo peer : backends) {
            boolean ok = panel.callPeerPost(peer, "/peer/allow", body);
            if (ok) sentAny = true;
            else if (config.debug) {
                logger.warn("[Shield] Failed to reach backendproxy {} at {}:{}", peer.name, peer.host, peer.pluginPort);
            }
        }
        if (!sentAny) {
            panel.whitelist(entry.ip, entry.uuid, entry.username, "ACTIVE");
        }
    }

    private void pushAllowToBackends(PlayerEntry entry) {
        pushAllowToBackends(entry, false, null);
    }

    private String generateToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(64);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private void pushReleaseToBackends(PlayerEntry entry) {
        JsonObject body = new JsonObject();
        body.addProperty("uuid", entry.uuid);
        body.addProperty("username", entry.username);
        body.addProperty("ip", entry.ip);

        List<PanelClient.PeerInfo> backends = panel.getPeersByType("backendproxy");
        for (PanelClient.PeerInfo peer : backends) {
            panel.callPeerPost(peer, "/peer/release", body);
        }
        panel.unwhitelist(entry.ip, entry.uuid, entry.username, "mainproxy_expired");
    }

    public SimpleCommand createCommandFor(ConfigManager.TransferCommand targetCmd) {
        return invocation -> {
            if (!(invocation.source() instanceof Player player)) {
                invocation.source().sendMessage(Component.text("Only players can use this command.", NamedTextColor.RED));
                return;
            }
            String uuid = player.getUniqueId().toString().toLowerCase();
            PlayerEntry entry = players.get(uuid);
            if (entry == null) {
                String curServer = player.getCurrentServer()
                        .map(sc -> sc.getServerInfo().getName())
                        .orElse(null);
                String ip = extractIp(player);
                if (curServer != null && config.isAuthPassedServer(curServer) && ip != null) {
                    entry = new PlayerEntry(uuid, player.getUsername(), ip, "mainproxy");
                    players.put(uuid, entry);
                } else {
                    player.sendMessage(Component.text("Please finish logging in before transferring.", NamedTextColor.RED));
                    return;
                }
            }
            final PlayerEntry finalEntry = entry;

            async.submit(() -> {
                int ttlSeconds = Math.max(15, config.graceSeconds + 7);
                String token = generateToken();
                finalEntry.state = "ACTIVE";
                finalEntry.graceUntil = System.currentTimeMillis() + (ttlSeconds * 1000L);

                // 1) Register one-time cryptographic token + whitelist in Web Panel first
                panel.registerTransferToken(token, finalEntry.ip, finalEntry.uuid, finalEntry.username, ttlSeconds);
                // 2) Push token + whitelist directly to backendproxy peer(s)
                pushAllowToBackends(finalEntry, true, token);
                // 3) Clear live mainproxy presence right before transfer packet so backendproxy allows it cleanly
                panel.pushPresence("leave", finalEntry.uuid, finalEntry.username);

                player.sendMessage(Component.text("Transferring to " + targetCmd.command + "...", NamedTextColor.GREEN));
                try {
                    player.transferToHost(new InetSocketAddress(targetCmd.ip, targetCmd.port));
                } catch (Throwable t) {
                    player.sendMessage(Component.text("Transfer requires Minecraft 1.20.5+ (or Geyser transfer).", NamedTextColor.YELLOW));
                }
            });
        };
    }

    public static String extractIp(Player player) {
        InetSocketAddress addr = player.getRemoteAddress();
        if (addr == null || addr.getAddress() == null) return null;
        String ip = addr.getAddress().getHostAddress();
        if (ip.startsWith("::ffff:")) ip = ip.substring(7);
        return ip;
    }

    public void shutdown() {
        async.shutdownNow();
    }
}
